"""`targets.<name>.external_libs` — one flag for external .lib code.

External library code ("not our work" — CRT, DirectX, import libs) is
flagged per target as ``module = "link-spec"``.  The flag drives three
things: progress accounting excludes the modules, `rebrew library match`
ingests the archives by default, and `rebrew build cmake-sources` emits the
specs as ``REBREW_EXTERNAL_LIBS`` so the build links the stock archive
at build time ("link it at the right place" — config order is link
order).
"""

from __future__ import annotations

lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.config import load_config
from rebrew.library.match import external_archive_args
from rebrew.naming import external_vas

PROJECT_TOML = """\
[project]
name = "t"
default_target = "game"

[targets.game]
binary = "bin/game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src"
module = "GAME"

[targets.game.external_libs]
KERNEL32 = "KERNEL32.lib"
D3DX8 = "references/libs/d3dx8.lib"
MSVCRT = ""

[compiler]
profile = "gcc-14.2.0"
command = "gcc"
includes = ""
libs = ""
"""


def _project(tmp_path: Path) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    (tmp_path / "src").mkdir(exist_ok=True)
    return tmp_path


class TestConfig:
    def test_parsed_and_uppercased(self, tmp_path: Path) -> None:
        root = _project(tmp_path)
        cfg = load_config(root=root)
        assert cfg.external_libs == {
            "KERNEL32": "KERNEL32.lib",
            "D3DX8": "references/libs/d3dx8.lib",
            "MSVCRT": "",
        }

    @pytest.mark.parametrize("module", ["LIBSTDC_.SO", "libstdc++.so.6"])
    def test_an_elf_library_keeps_its_file_name(self, tmp_path: Path, module: str) -> None:
        """Its rows are found by that name and by the one that 6.193.0 stored."""
        from rebrew.naming import load_data

        root = _project(tmp_path)
        project = root / "rebrew-project.toml"
        text = project.read_text(encoding="utf-8").replace("D3DX8 =", '"libstdc++.so.6" =')
        project.write_text(text, encoding="utf-8")
        write_source(
            root / "src" / "library_libstdc.h",
            "_new\n",
            encoding="utf-8",
            metadata_fields={f"{module}.0x2000": {"kind": "LIBRARY"}},
        )
        cfg = load_config(root=root)
        assert set(cfg.external_libs) == {"KERNEL32", "libstdc++.so.6", "MSVCRT"}
        assert set(load_data(cfg)[1]) == {0x2000}

    def test_a_pe_project_with_both_names_of_a_dll(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Rows of 6.193.0 stay, new rows get the whole name, and status and lint see one DLL."""
        from rebrew.library.identify import LibCandidate, _existing_vas, write_candidates
        from rebrew.metadata.functions import load_metadata
        from rebrew.naming import load_data

        root = _project(tmp_path)
        project = root / "rebrew-project.toml"
        text = project.read_text(encoding="utf-8").replace("D3DX8 =", '"libstdc++-6" =')
        project.write_text(text, encoding="utf-8")
        write_source(
            root / "src" / "library_libstdc_6.h",
            "_old\n",
            encoding="utf-8",
            metadata_fields={"LIBSTDC_6.0x401000": {"kind": "LIBRARY", "name": "old"}},
        )
        monkeypatch.chdir(root)
        cfg = load_config(root=root)
        found = [
            LibCandidate(va=va, name=name, module="LIBSTDC++-6", kind="import", confidence=0.3)
            for va, name in ((0x401000, "old"), (0x401010, "new"))
        ]
        assert write_candidates(cfg, found, _existing_vas(cfg)) == 1
        rows = {va: module for module, va in load_metadata(cfg.metadata_dir)}
        assert rows == {0x401000: "LIBSTDC_6", 0x401010: "LIBSTDC++-6"}
        assert set(load_data(cfg)[1]) == set(rows)
        status = cli_payload(CliRunner().invoke(app, ["status", "--json"]))
        assert status["modules"] == {"LIBSTDC++-6": {"LIBRARY": 2}}
        lint = CliRunner().invoke(app, ["lint", "--json"])
        assert "W035" not in lint.output

    def test_missing_map_is_empty(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            PROJECT_TOML.split("[targets.game.external_libs]", maxsplit=1)[0]
            + '[compiler]\nprofile = "gcc-14.2.0"\ncommand = "gcc"\nincludes = ""\nlibs = ""\n',
            encoding="utf-8",
        )
        (tmp_path / "src").mkdir(exist_ok=True)
        cfg = load_config(root=tmp_path)
        assert cfg.external_libs == {}


class TestExternalVas:
    def test_library_rows_and_flagged_modules(self) -> None:
        existing = {
            0x1000: {"kind": "FUNCTION", "module": "GAME", "status": "EXACT"},
            0x2000: {"kind": "LIBRARY", "module": "GAME", "status": "EXACT"},
            0x3000: {"kind": "FUNCTION", "module": "D3DX8", "status": "RELOC"},
            0x4000: {"kind": "FUNCTION", "module": "OTHER", "status": "STUB"},
        }
        got = external_vas(existing, {"KERNEL32": "KERNEL32.lib", "D3DX8": "x.lib"})
        assert got == {0x2000, 0x3000}


class TestCmakeSources:
    def test_emits_external_libs_in_config_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.buildsys.cmake_sources import app as cs_app

        root = _project(tmp_path)
        monkeypatch.chdir(root)
        result = CliRunner().invoke(cs_app, ["--json", "--dry-run"])
        assert result.exit_code == 0
        doc = cli_payload(result)
        # Config order preserved (link order: KERNEL32 before D3DX8);
        # empty specs contribute no archive.
        assert doc["external_libs"] == ["KERNEL32.lib", "references/libs/d3dx8.lib"]


class TestLibMatchDefaults:
    def test_path_specs_are_libs_bare_specs_are_stock(self, tmp_path: Path) -> None:
        root = _project(tmp_path)
        cfg = load_config(root=root)
        libs, stock = external_archive_args(cfg)
        assert libs == [root / "references" / "libs" / "d3dx8.lib"]
        assert stock == ["KERNEL32.lib"]

    def test_identified_only_module_contributes_nothing(self, tmp_path: Path) -> None:
        root = _project(tmp_path)
        cfg = load_config(root=root)
        libs, stock = external_archive_args(cfg)
        # Exact: a bare ``all(... not in s)`` also passes when every spec
        # is dropped, so the identified-only MSVCRT="" exclusion is pinned
        # against the two specs that must survive.
        assert stock == ["KERNEL32.lib"]
        assert libs == [root / "references" / "libs" / "d3dx8.lib"]


class TestDoctor:
    def test_warns_on_missing_archive(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_external_libs

        root = _project(tmp_path)
        cfg = load_config(root=root)
        result = check_external_libs(cfg)
        assert result.name == "External libraries"
        assert result.status == "warn"
        assert "D3DX8" in result.message

    def test_passes_when_archives_exist(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_external_libs

        root = _project(tmp_path)
        (root / "references/libs").mkdir(parents=True)
        (root / "references/libs/d3dx8.lib").write_bytes(b"!")
        cfg = load_config(root=root)
        result = check_external_libs(cfg)
        assert result.status == "pass"

    def test_skips_when_nothing_flagged(self, tmp_path: Path) -> None:
        from rebrew.doctor import check_external_libs

        (tmp_path / "rebrew-project.toml").write_text(
            PROJECT_TOML.split("[targets.game.external_libs]", maxsplit=1)[0]
            + '[compiler]\nprofile = "gcc-14.2.0"\ncommand = "gcc"\nincludes = ""\nlibs = ""\n',
            encoding="utf-8",
        )
        (tmp_path / "src").mkdir(exist_ok=True)
        cfg = load_config(root=tmp_path)
        assert check_external_libs(cfg).status == "skip"
