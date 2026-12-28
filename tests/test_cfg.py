"""Tests for ``rebrew cfg`` (programmatic config editor)."""

import json
import os
import re
from functools import cache
from pathlib import Path
lazy from collections.abc import Generator

import pytest
import tomlkit
from bin_util import make_pe_stub
from cli_json import cli_payload
from typer import Exit as TyperExit

from rebrew.binary.cfg import (
    _BOOL_CONFIG_KEYS,
    _detect_format_and_arch,
    _plain_value,
    _redact_secrets,
    _resolve_target,
    load_toml,
    save_toml,
)
from rebrew.config import ConfigWarning

#: The loader package whose boolean reads ``_BOOL_CONFIG_KEYS`` must cover.
_CONFIG_DIR = Path(__file__).resolve().parents[1] / "src" / "rebrew" / "config"


@cache
def _config_source() -> str:
    """Concatenated ``rebrew.config`` sources; boolean-key gates re-read the package."""
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(_CONFIG_DIR.glob("*.py")))


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

SAMPLE_TOML = """\
# Project config
[targets."server.dll"]
binary = "original/Server/server.dll"
format = "pe"
arch = "x86_32"
reversed_dir = "src/server.dll"
bin_dir = "bin/server.dll"
origins = ["GAME", "ZLIB"]

# Per-target cflags
[targets."server.dll".compiler.cflags_presets]
ZLIB = "/O3"

[compiler]
profile = "msvc-6.0"
command = "wine CL.EXE"
cflags = "/O2 /Gd"

[compiler.cflags_presets]
GAME = "/O2 /Gd"
MSVCRT = "/O1"
"""

TOML_WITH_DEFAULT_TARGET = """\
[project]
default_target = "client"

[targets.server]
binary = "server.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/server"

[targets.client]
binary = "client.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/client"
"""


def _make_project(tmp_path: Path, toml_content: str = SAMPLE_TOML) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(toml_content, encoding="utf-8")
    return tmp_path


def _dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


# ---------------------------------------------------------------------------
# load_toml / save_toml
# ---------------------------------------------------------------------------


class TestLoadSave:
    def test_round_trip_preserves_comments(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        save_toml(doc, path)
        result = path.read_text(encoding="utf-8")
        assert "# Project config" in result
        assert "# Per-target cflags" in result

    def test_save_dry_run_does_not_write(self, tmp_path: Path) -> None:
        """--dry-run must preview the write without touching the disk."""
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        doc["compiler"]["timeout"] = 120
        save_toml(doc, path, dry_run=True)
        # File unchanged: the timeout key is absent.
        result = path.read_text(encoding="utf-8")
        assert "timeout" not in result

    def test_load_nonexistent_raises(self, tmp_path: Path) -> None:
        with pytest.raises(TyperExit):
            load_toml(tmp_path)


# ---------------------------------------------------------------------------
# _resolve_target
# ---------------------------------------------------------------------------


class TestResolveTarget:
    def test_default_first_target(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        assert _resolve_target(doc, None) == "server.dll"

    def test_project_default_target(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, TOML_WITH_DEFAULT_TARGET)
        doc, _ = load_toml(root)
        assert _resolve_target(doc, None) == "client"

    def test_explicit_target(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        assert _resolve_target(doc, "server.dll") == "server.dll"

    def test_missing_target_raises(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        with pytest.raises(TyperExit):
            _resolve_target(doc, "nonexistent")


# ---------------------------------------------------------------------------
# Functional tests via direct function calls
# ---------------------------------------------------------------------------


class TestAddTarget:
    def test_adds_target_section(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)

        # Simulate add-target
        targets = doc["targets"]
        tgt = tomlkit.table()
        tgt.add("binary", "original/client.exe")
        tgt.add("format", "pe")
        tgt.add("arch", "x86_32")
        tgt.add("reversed_dir", "src/client.exe")
        tgt.add("bin_dir", "bin/client.exe")
        tgt.add("origins", ["GAME"])
        targets["client.exe"] = tgt
        save_toml(doc, path)

        doc2, _ = load_toml(root)
        assert "client.exe" in doc2["targets"]
        assert doc2["targets"]["client.exe"]["arch"] == "x86_32"

    def test_target_accessible_after_add(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        assert "server.dll" in doc["targets"]


class TestRemoveTarget:
    def test_removes_target(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        del doc["targets"]["server.dll"]
        save_toml(doc, path)

        doc2, _ = load_toml(root)
        assert "server.dll" not in doc2.get("targets", {})


class TestAddOrigin:
    def test_adds_origin(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        origins = doc["targets"]["server.dll"]["origins"]
        origins.append("MSVCRT")
        save_toml(doc, path)

        doc2, _ = load_toml(root)
        assert "MSVCRT" in doc2["targets"]["server.dll"]["origins"]

    def test_no_duplicate(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        origins = doc["targets"]["server.dll"]["origins"]
        assert "GAME" in origins
        # A second "GAME" appears twice in the raw list (tomlkit arrays allow
        # duplicates); the count confirms the initial state had exactly one.
        initial_count = list(origins).count("GAME")
        origins.append("GAME")
        save_toml(doc, path)
        doc2, _ = load_toml(root)
        origins2 = doc2["targets"]["server.dll"]["origins"]
        assert list(origins2).count("GAME") == initial_count + 1


class TestRemoveOrigin:
    def test_removes_origin(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        origins = doc["targets"]["server.dll"]["origins"]
        origins.remove("ZLIB")
        save_toml(doc, path)

        doc2, _ = load_toml(root)
        assert "ZLIB" not in doc2["targets"]["server.dll"]["origins"]
        assert "GAME" in doc2["targets"]["server.dll"]["origins"]


class TestSetCflags:
    def test_set_target_cflags(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        doc["targets"]["server.dll"]["compiler"]["cflags_presets"]["GAME"] = "/O1 /Gd"
        save_toml(doc, path)

        doc2, _ = load_toml(root)
        assert doc2["targets"]["server.dll"]["compiler"]["cflags_presets"]["GAME"] == "/O1 /Gd"

    def test_set_global_cflags(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        doc["compiler"]["cflags_presets"]["ZLIB"] = "/O3"
        save_toml(doc, path)

        doc2, _ = load_toml(root)
        assert doc2["compiler"]["cflags_presets"]["ZLIB"] == "/O3"


class TestSetScalar:
    def test_set_existing_key(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        doc["compiler"]["cflags"] = "/O1"
        save_toml(doc, path)

        doc2, _ = load_toml(root)
        assert doc2["compiler"]["cflags"] == "/O1"

    def test_set_nested_key(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)
        doc["targets"]["server.dll"]["arch"] = "x86_64"
        save_toml(doc, path)

        doc2, _ = load_toml(root)
        assert doc2["targets"]["server.dll"]["arch"] == "x86_64"


class TestSetScalarCLI:
    def test_set_refuses_to_replace_a_table(self, tmp_path: Path, monkeypatch) -> None:
        """A scalar over [compiler] would leave a project no cfg command can load."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        before = (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")
        result = runner.invoke(cfg_app, ["set", "compiler", "msvc-6.0"])
        assert result.exit_code != 0
        assert "table" in result.output
        assert (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8") == before

    def test_bare_target_scoped_key_routes_to_default_target(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """`cfg set binary x.exe` must write [targets.<default>], not a top-level key."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "binary", "original/game.exe"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["binary"] == "original/game.exe"
        assert "binary" not in doc  # no stray top-level key

    def test_bare_target_scoped_key_routes_module(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "module", "GAME"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["module"] == "GAME"

    def test_explicit_target_path_still_works(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "targets.server.dll.binary", "original/other.exe"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["binary"] == "original/other.exe"
        assert "binary" not in doc

    def test_global_key_unaffected(self, tmp_path: Path, monkeypatch) -> None:
        """compiler.cflags is not target-scoped — no routing, no top-level key."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "compiler.cflags", "/O2"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["compiler"]["cflags"] == "/O2"
        assert "binary" not in doc

    def test_bare_project_scoped_key_routes_to_project(self, tmp_path: Path, monkeypatch) -> None:
        """`cfg set jobs 8` must write [project].jobs, not a top-level `jobs`
        key — the top-level write was rejected by the config reader
        ('unrecognized top-level keys: {\'jobs\'}') on every later tool run
        while leaving [project].jobs untouched."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "jobs", "8"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["project"]["jobs"] == 8
        assert "jobs" not in doc  # no stray top-level key

    def test_bare_project_scoped_key_routes_name(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "output_dir", "out2"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["project"]["output_dir"] == "out2"
        assert "output_dir" not in doc


class TestCommentsPreserved:
    def test_comments_survive_all_operations(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, path = load_toml(root)

        # Mutate
        doc["targets"]["server.dll"]["origins"].append("ENGINE")
        doc["compiler"]["cflags"] = "/O1"
        save_toml(doc, path)

        text = path.read_text(encoding="utf-8")
        assert "# Project config" in text
        assert "# Per-target cflags" in text


class TestDetectFormat:
    """Test format detection via _detect_format_and_arch (format component)."""

    def test_pe(self, tmp_path: Path) -> None:
        f = make_pe_stub(tmp_path / "test.dll")
        fmt, _ = _detect_format_and_arch(f)
        assert fmt == "pe"

    def test_elf(self, tmp_path: Path) -> None:
        f = tmp_path / "test.so"
        f.write_bytes(b"\x7fELF" + b"\x00" * 100)
        fmt, _ = _detect_format_and_arch(f)
        assert fmt == "elf"

    def test_macho(self, tmp_path: Path) -> None:
        f = tmp_path / "test.dylib"
        f.write_bytes(b"\xfe\xed\xfa\xce" + b"\x00" * 100)
        fmt, _ = _detect_format_and_arch(f)
        assert fmt == "macho"

    def test_unknown_detects_nothing(self, tmp_path: Path) -> None:
        f = tmp_path / "test.bin"
        f.write_bytes(b"\x00" * 100)
        assert _detect_format_and_arch(f) == (None, None)

    def test_nonexistent_detects_nothing(self, tmp_path: Path) -> None:
        assert _detect_format_and_arch(tmp_path / "nope") == (None, None)

    def test_unrecognized_format_warns(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        f = tmp_path / "test.bin"
        f.write_bytes(b"\x00\x00\x00\x00" + b"\x00" * 100)
        fmt, _ = _detect_format_and_arch(f)
        assert fmt is None
        captured = capsys.readouterr()
        assert "warning:" in captured.err
        assert "unrecognized binary format" in captured.err

    def test_nonexistent_file_warns(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        fmt, _ = _detect_format_and_arch(tmp_path / "nonexistent.dll")
        assert fmt is None
        captured = capsys.readouterr()
        assert "warning:" in captured.err
        assert "cannot read" in captured.err


class TestDetectFormatAndArch:
    @pytest.mark.parametrize(
        ("ei_class", "ei_data", "endian", "machine", "expected_arch"),
        [
            (1, 1, "<", 3, "x86_32"),  # EM_386
            (2, 1, "<", 62, "x86_64"),  # EM_X86_64
            (1, 2, ">", 40, "arm32"),  # EM_ARM
            (2, 2, ">", 183, "arm64"),  # EM_AARCH64
        ],
    )
    def test_elf(
        self,
        tmp_path: Path,
        ei_class: int,
        ei_data: int,
        endian: str,
        machine: int,
        expected_arch: str,
    ) -> None:
        import struct

        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = ei_class
        header[5] = ei_data
        struct.pack_into(f"{endian}H", header, 18, machine)
        f = tmp_path / "test.elf"
        f.write_bytes(bytes(header))
        fmt, arch = _detect_format_and_arch(f)
        assert fmt == "elf"
        assert arch == expected_arch

    @pytest.mark.parametrize(("machine", "expected_arch"), [(0x14C, "x86_32"), (0x8664, "x86_64")])
    def test_pe(self, tmp_path: Path, machine: int, expected_arch: str) -> None:
        f = make_pe_stub(tmp_path / "test.exe", machine=machine)
        fmt, arch = _detect_format_and_arch(f)
        assert fmt == "pe"
        assert arch == expected_arch

    def test_plain_mz_defaults_x86_16(self, tmp_path: Path) -> None:
        """A plain DOS MZ (no NE/PE signature) detects as mz/x86_16, not the
        pe/x86_32 default that would mis-disassemble it."""
        f = tmp_path / "game.exe"
        f.write_bytes(b"MZ" + b"\x00" * 200)
        fmt, arch = _detect_format_and_arch(f)
        assert fmt == "mz"
        assert arch == "x86_16"


# ---------------------------------------------------------------------------
# CLI-level tests (end-to-end via CliRunner)
# ---------------------------------------------------------------------------

from typer.testing import CliRunner  # ruff: ignore[module-import-not-at-top-of-file] -- section-local import after helpers defined above

from rebrew.binary.cfg import app as cfg_app  # ruff: ignore[module-import-not-at-top-of-file] -- section-local import after helpers defined above

runner = CliRunner()


class TestCLIListTargets:
    def test_list_targets_output(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "list"])
        assert result.exit_code == 0
        assert "server.dll" in result.output

    def test_list_targets_no_targets(self, tmp_path: Path, monkeypatch) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            "[compiler]\nprofile = 'msvc-6.0'\n", encoding="utf-8"
        )
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "list"])
        assert result.exit_code == 0
        assert "No targets defined" in result.output

    def test_list_targets_marks_project_default(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path, TOML_WITH_DEFAULT_TARGET)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "list", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        defaults = [item["name"] for item in data["items"] if item["default"]]
        assert data["total"] == len(data["items"])
        assert defaults == ["client"]


class TestCLIShow:
    def test_show_all(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["show"])
        assert result.exit_code == 0
        assert "server.dll" in result.output
        assert "msvc-6.0" in result.output

    def test_show_key(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["show", "compiler.cflags"])
        assert result.exit_code == 0
        assert "/O2 /Gd" in result.output

    def test_show_missing_key(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["show", "nonexistent.key"])
        assert result.exit_code == 2, result.output
        assert "Key 'nonexistent.key' not found" in result.output


class TestCLIAddRemoveTarget:
    def test_add_target_refuses_to_reuse_a_different_copied_binary(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Two versions sharing a file name must not end up on the first version's bytes."""
        import tomllib

        project = tmp_path / "project"
        _make_project(_dir(project))
        monkeypatch.chdir(project)
        for version in ("v1", "v2"):
            (tmp_path / version).mkdir()
            (tmp_path / version / "game.exe").write_bytes(f"MZ-{version}".encode())
        base = ["target", "add", "--arch", "x86_32", "--force", "--json"]
        first = runner.invoke(
            cfg_app, [*base[:2], "one", "--binary", str(tmp_path / "v1" / "game.exe"), *base[2:]]
        )
        assert first.exit_code == 0, first.output
        again = runner.invoke(
            cfg_app,
            [*base[:2], "one_again", "--binary", str(tmp_path / "v1" / "game.exe"), *base[2:]],
        )
        assert again.exit_code == 0, again.output  # the same bytes are reused
        second = runner.invoke(
            cfg_app, [*base[:2], "two", "--binary", str(tmp_path / "v2" / "game.exe"), *base[2:]]
        )
        assert second.exit_code != 0
        assert "original/game.exe" in " ".join(second.output.split())
        assert (project / "original" / "game.exe").read_bytes() == b"MZ-v1"
        doc = tomllib.loads((project / "rebrew-project.toml").read_text(encoding="utf-8"))
        assert "two" not in doc["targets"]

    def test_add_target_creates_dirs(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        # Binary must exist; pass --force to skip detection when it doesn't.
        result = runner.invoke(
            cfg_app,
            [
                "target",
                "add",
                "client.exe",
                "--binary",
                "original/client.exe",
                "--arch",
                "x86_32",
                "--force",
            ],
        )
        assert result.exit_code == 0
        assert "Added" in result.output
        assert (tmp_path / "src" / "client.exe").is_dir()
        assert (tmp_path / "bin" / "client.exe").is_dir()
        doc, _ = load_toml(tmp_path)
        assert "client.exe" in doc["targets"]

    def test_add_target_idempotent(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        # server.dll already exists in SAMPLE_TOML
        result = runner.invoke(
            cfg_app,
            ["target", "add", "server.dll", "--binary", "original/Server/server.dll"],
        )
        assert result.exit_code == 0
        assert "already exists" in result.output
        # Identical re-add is a no-op: the stored stanza is untouched.
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["binary"] == "original/Server/server.dll"

    def test_add_target_existing_with_different_binary_conflicts(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        # Same name, different binary: refuse; a silent no-op makes the new
        # binary look registered while the stanza names the old one.
        for args, field in (
            (["--binary", "original/other.dll"], "binary"),
            (["--binary", "original/Server/server.dll", "--arch", "x86_64"], "arch"),
        ):
            result = runner.invoke(cfg_app, ["target", "add", "server.dll", *args])
            assert result.exit_code == 2, result.output
            assert "already exists with different" in result.output
            assert field in result.output
            doc, _ = load_toml(tmp_path)
            assert doc["targets"]["server.dll"]["binary"] == "original/Server/server.dll"
            assert doc["targets"]["server.dll"]["arch"] == "x86_32"

    def test_add_target_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            [
                "target",
                "add",
                "client.exe",
                "--binary",
                "original/client.exe",
                "--arch",
                "x86_32",
                "--force",
                "--dry-run",
            ],
        )
        assert result.exit_code == 0
        assert "Dry run: would" in result.output
        doc, _ = load_toml(tmp_path)
        assert "client.exe" not in doc.get("targets", {})
        assert not (tmp_path / "src" / "client.exe").exists()
        assert not (tmp_path / "bin" / "client.exe").exists()

    def test_add_target_dry_run_does_not_copy_an_absolute_binary(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        _make_project(tmp_path)
        binary = make_pe_stub(tmp_path / "client.exe")
        monkeypatch.chdir(tmp_path)
        before = {
            path
            for path in tmp_path.rglob("*")
            if ".rebrew" not in path.parts and path.name != "rebrew-project.toml.lock"
        }

        result = runner.invoke(
            cfg_app,
            [
                "target",
                "add",
                "client",
                "--binary",
                str(binary),
                "--dry-run",
                "--json",
            ],
        )

        assert result.exit_code == 0, result.output
        assert cli_payload(result)["dry_run"] is True
        assert {
            path
            for path in tmp_path.rglob("*")
            if ".rebrew" not in path.parts and path.name != "rebrew-project.toml.lock"
        } == before

    def test_remove_target(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "remove", "server.dll", "--force"])
        assert result.exit_code == 0
        assert "Removed" in result.output
        doc, _ = load_toml(tmp_path)
        assert "server.dll" not in doc.get("targets", {})

    def test_remove_target_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "remove", "server.dll", "--dry-run"])
        assert result.exit_code == 0
        assert "Dry run: would" in result.output
        doc, _ = load_toml(tmp_path)
        assert "server.dll" in doc.get("targets", {})

    def test_remove_target_confirm_prompts_on_stderr(self, tmp_path: Path, monkeypatch) -> None:
        """The confirm prompt must not pollute stdout; declining keeps the target."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        result = runner.invoke(cfg_app, ["target", "remove", "server.dll"], input="n\n")
        # Declining is a usage error (2), not the mismatch code (1).
        assert result.exit_code == 2
        assert "Remove target 'server.dll'" in result.stderr
        assert "Remove target" not in result.stdout
        doc, _ = load_toml(tmp_path)
        assert "server.dll" in doc.get("targets", {})

    def test_remove_target_idempotent(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "remove", "nonexistent"])
        assert result.exit_code == 0
        assert "No changes made." in result.output and "removed" not in result.output

    def test_add_target_json_missing_binary(self, tmp_path: Path, monkeypatch) -> None:
        """A missing binary exits 2 with a JSON error envelope on stderr."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            ["target", "add", "ghost", "--binary", "original/ghost.exe", "--json"],
        )
        assert result.exit_code == 2
        data = cli_payload(result)
        assert data["code"] == 2
        assert "does not exist" in data["error"]

    def test_add_target_json_success(self, tmp_path: Path, monkeypatch) -> None:
        """Successful --json add-target emits one JSON document on stdout."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            [
                "target",
                "add",
                "client.exe",
                "--binary",
                "original/client.exe",
                "--arch",
                "x86_32",
                "--force",
                "--json",
            ],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["added"] is True
        assert data["target"] == "client.exe"
        assert data["forced_missing_binary"] is True
        doc, _ = load_toml(tmp_path)
        assert "client.exe" in doc["targets"]

    def test_a_missing_binary_is_not_auto_detected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app, ["target", "add", "ghost", "--binary", "original/ghost.exe", "--force"]
        )
        assert result.exit_code == 0, result.output
        assert "Format: PE (default), Arch: x86_32 (default)\n" in result.output
        assert "Language: C, .c files (default)\n" in result.output

    @pytest.mark.parametrize("dry_run", [False, True])
    @pytest.mark.parametrize(
        ("content", "flags", "said"),
        [
            (b"PE", [], "Format: PE (detected), Arch: x86_32 (detected)"),
            (b"PE", ["--arch", "x86_64"], "Format: PE (detected), Arch: x86_64 (supplied)"),
            (b"\x00" * 100, [], "Format: PE (default), Arch: x86_32 (default)"),
            (
                b"\x00" * 100,
                ["--format", "elf", "--source-ext", ".cc"],
                "Format: ELF (supplied), Arch: x86_32 (default)",
            ),
        ],
    )
    def test_format_and_architecture_name_their_own_origin(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        content: bytes,
        flags: list[str],
        said: str,
        dry_run: bool,
    ) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        binary = tmp_path / "original" / "client.exe"
        binary.parent.mkdir(exist_ok=True)
        if content == b"PE":
            make_pe_stub(binary)
        else:
            binary.write_bytes(content)
        command = ["target", "add", "client", "--binary", "original/client.exe", *flags]
        result = runner.invoke(cfg_app, [*command, *(["--dry-run"] if dry_run else [])])
        assert result.exit_code == 0, result.output
        assert said in result.output
        assert "defaulting to" not in result.output
        if "--source-ext" in flags:
            assert "Source files: .cc (supplied)" in result.output
            assert "Language:" not in result.output

    def test_add_target_json_idempotent(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            ["target", "add", "server.dll", "--binary", "original/Server/server.dll", "--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data == {"target": "server.dll", "added": False, "existed": True, "changed": False}

    def test_add_existing_target_with_another_binary_reports_conflict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        config = tmp_path / "rebrew-project.toml"
        before = config.read_bytes()
        result = runner.invoke(
            cfg_app,
            ["target", "add", "server.dll", "--binary", "original/other.dll", "--json"],
        )
        assert result.exit_code == 2
        assert not result.stdout
        error = json.loads(result.stderr.splitlines()[-1])["error"]
        assert error["kind"] == "conflict"
        assert "binary" in error["message"]
        assert config.read_bytes() == before

    def test_remove_target_json_requires_force(self, tmp_path: Path, monkeypatch) -> None:
        """--json without --force must not hang on an interactive confirm."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "remove", "server.dll", "--json"])
        assert result.exit_code == 2
        data = json.loads(result.stderr.strip().splitlines()[-1])
        assert data["error"]["kind"] == "confirmation_required"
        assert "--force" in data["error"]["hint"]

    def test_remove_target_json_success(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "remove", "server.dll", "--force", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data == {"removed": True, "target": "server.dll", "changed": True}
        doc, _ = load_toml(tmp_path)
        assert "server.dll" not in doc.get("targets", {})

    def test_remove_module_json_requires_force(self, tmp_path: Path, monkeypatch) -> None:
        """--json without --force must not hang on an interactive confirm."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app, ["module", "remove", "ZLIB", "--target", "server.dll", "--json"]
        )
        assert result.exit_code == 2
        data = json.loads(result.stderr.strip().splitlines()[-1])
        assert data["error"]["kind"] == "confirmation_required"
        assert "--force" in data["error"]["hint"]

    def test_remove_module_json_success(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            ["module", "remove", "ZLIB", "--target", "server.dll", "--force", "--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["removed"] is True
        assert data["module"] == "ZLIB"
        assert data["target"] == "server.dll"
        assert "ZLIB" not in data["origins"]
        doc, _ = load_toml(tmp_path)
        assert "ZLIB" not in doc["targets"]["server.dll"]["origins"]

    def test_remove_module_json_idempotent(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            ["module", "remove", "MISSING", "--target", "server.dll", "--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data == {
            "removed": False,
            "module": "MISSING",
            "target": "server.dll",
            "already_removed": True,
            "changed": False,
        }

    def test_add_module_json_success(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app, ["module", "add", "CRYPTO", "--target", "server.dll", "--json"]
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["added"] is True
        assert data["changed"] is True
        assert data["module"] == "CRYPTO"
        assert "CRYPTO" in data["origins"]
        doc, _ = load_toml(tmp_path)
        assert "CRYPTO" in doc["targets"]["server.dll"]["origins"]

    def test_add_module_json_idempotent(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app, ["module", "add", "GAME", "--target", "server.dll", "--json"]
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data == {
            "added": False,
            "module": "GAME",
            "target": "server.dll",
            "origins": ["GAME", "ZLIB"],
            "already_present": True,
            "changed": False,
        }


class TestCLISet:
    def test_set_string(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "compiler.cflags", "/O1"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["compiler"]["cflags"] == "/O1"

    def test_set_quoted_target_segment(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", 'targets."server.dll".raw_link', "build/x.dll"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["raw_link"] == "build/x.dll"
        assert set(doc["targets"]) == {"server.dll"}

    def test_set_int(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "compiler.workers", "4"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["compiler"]["workers"] == 4

    def test_set_hex(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "compiler.image_base", "0x10000000"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["compiler"]["image_base"] == 0x10000000

    def test_set_float(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "matcher.threshold", "0.5"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["matcher"]["threshold"] == 0.5

    @pytest.mark.parametrize(
        ("key", "warning"),
        [
            (
                "timeout",
                "rebrew does not read timeout; did you mean compiler.timeout or llm.timeout?",
            ),
            (
                "compiler.cflgs",
                "rebrew does not read compiler.cflgs; did you mean compiler.cflags?",
            ),
            ("targets.server.dll.nope", "rebrew does not read targets.server.dll.nope"),
            ("targets.server.dll.binary", None),
            ("matcher.threshold", "rebrew does not read matcher.threshold"),
            ("compiler.cflags", None),
            ("project.lint.brace_style", None),
            (
                "project.lint.brace",
                "rebrew does not read project.lint.brace; did you mean project.lint.brace_style?",
            ),
            ("metadata.backend", None),
        ],
    )
    def test_set_names_a_key_nothing_reads(
        self, tmp_path: Path, monkeypatch, key: str, warning: str | None
    ) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", key, "5", "--dry-run"])
        assert result.exit_code == 0, result.output
        text = " ".join(result.stderr.split())
        assert (f"warning: {warning} Dry run:" in text) if warning else ("warning" not in text)
        quiet = runner.invoke(cfg_app, ["set", key, "5", "--dry-run", "--json"])
        assert quiet.stderr == ""

    def test_set_lax_float_spellings_stay_string(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        for raw in ("1_0.5", "١٢.٥"):
            result = runner.invoke(cfg_app, ["set", "matcher.threshold", raw])
            assert result.exit_code == 0
            doc, _ = load_toml(tmp_path)
            assert doc["matcher"]["threshold"] == raw

    def test_set_non_finite_stays_string(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        for raw in ("nan", "inf", "1e999"):
            result = runner.invoke(cfg_app, ["set", "matcher.threshold", raw])
            assert result.exit_code == 0
            doc, _ = load_toml(tmp_path)
            assert doc["matcher"]["threshold"] == raw

    def test_set_api_key_refused(self, tmp_path: Path, monkeypatch) -> None:
        """Non-empty secrets must not ride on argv via cfg set."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        api_key = "sk-live-super-secret-value"
        result = runner.invoke(cfg_app, ["set", "llm.api_key", api_key])
        assert result.exit_code == 2
        assert api_key not in result.output
        # One message names both the refusal and the env alternative; a
        # bare `or` here passed if either half vanished.
        assert "refusing to set llm.api_key via CLI" in result.output
        assert "REBREW_LLM_API_KEY" in result.output
        doc, _ = load_toml(tmp_path)
        assert "llm" not in doc

    def test_set_api_key_empty_clears(self, tmp_path: Path, monkeypatch) -> None:
        """Empty value clears a committed key without putting a secret on argv."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        doc, path = load_toml(tmp_path)
        doc["llm"] = {"api_key": "sk-already-committed"}
        save_toml(doc, path)
        result = runner.invoke(cfg_app, ["set", "llm.api_key", ""])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["llm"]["api_key"] == ""

    def test_set_recompile_url_rejects_invalid(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "compiler.recompile_url", "ftp://evil"])
        assert result.exit_code != 0
        assert "http" in result.output.lower()

    def test_show_api_key_redacts_secret(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        api_key = "sk-show-must-not-print"
        doc, path = load_toml(tmp_path)
        doc["llm"] = {"api_key": api_key}
        save_toml(doc, path)
        result = runner.invoke(cfg_app, ["show", "llm.api_key"])
        assert result.exit_code == 0
        assert api_key not in result.stdout
        assert "***" in result.stdout

    def test_raw_json_redacts_api_key(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        api_key = "sk-raw-dump-secret"
        doc, path = load_toml(tmp_path)
        doc["llm"] = {"api_key": api_key}
        save_toml(doc, path)
        result = runner.invoke(cfg_app, ["raw", "--format", "json"])
        assert result.exit_code == 0
        assert api_key not in result.stdout
        assert "***" in result.stdout

    def test_show_dsn_and_list_secrets_redact(self, tmp_path: Path, monkeypatch) -> None:
        """The pgsql DSN embeds a password; list-valued credential keys redact too."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        doc, path = load_toml(tmp_path)
        doc["metadata"] = {
            "pgsql": {"dsn": "postgres://u:dsn-secret@h/db?sslmode=require", "project": "p"}
        }
        doc["custom"] = {"tokens": ["list-secret"]}
        save_toml(doc, path)
        for args in (
            ["show", "metadata.pgsql.dsn"],
            ["show"],
            ["show", "--json"],
            ["raw"],
            ["show", "metadata.pgsql"],
            ["show", "custom.tokens"],
            ["show", "custom.tokens", "--json"],
        ):
            result = runner.invoke(cfg_app, list(args))
            assert result.exit_code == 0, (args, result.stdout)
            assert "dsn-secret" not in result.stdout, args
            assert "list-secret" not in result.stdout, args
        refused = runner.invoke(
            cfg_app, ["set", "metadata.pgsql.dsn", "postgres://u:new-secret@h/db", "--dry-run"]
        )
        assert refused.exit_code != 0
        assert "new-secret" not in refused.stdout

    def test_plain_value_redacts_like_the_toml_round_trip(self) -> None:
        """``_plain_value`` + ``_redact_secrets`` match the old dumps/reparse output shape."""
        doc = tomlkit.parse(
            '[llm]\napi_key = "sk-plain"\nmodel = "m"\n[custom]\ntokens = ["t1"]\n'
            "n = 1\nf = 1.5\nb = true\narr = [1, 2]\nd = 2024-01-01T00:00:00Z\n"
        )
        plain = _redact_secrets(_plain_value(doc))
        assert plain["llm"] == {"api_key": "***", "model": "m"}
        assert plain["custom"]["tokens"] == "***"
        assert plain["custom"]["n"] == 1 and type(plain["custom"]["n"]) is int
        assert plain["custom"]["b"] is True
        assert plain["custom"]["arr"] == [1, 2]
        assert str(plain["custom"]["d"]).startswith("2024-01-01")

    @pytest.mark.parametrize(
        ("key", "bad", "message"),
        [
            ("format", "invalid_fmt", "unknown format"),
            ("arch", "invalid_arch", "unknown arch"),
            ("ghidra_backend", "invalid_backend", "unknown ghidra_backend"),
            ("cache.backend", "invalid_cache", "not a registered backend"),
            ("llm.model", "latest", "unpinned alias"),
        ],
    )
    def test_set_rejects_invalid(self, tmp_path: Path, monkeypatch, key, bad, message) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", key, bad])
        assert result.exit_code != 0
        assert message in result.output

    def test_set_llm_budget_rejects_a_non_integer(self, tmp_path: Path, monkeypatch) -> None:
        """A ceiling the loader refuses is refused where it was typed."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        for key, bad in (
            ("llm.max_requests", "lots"),
            ("llm.max_tokens", "1.5"),
            ("llm.timeout", "2"),
        ):
            result = runner.invoke(cfg_app, ["set", key, bad])
            assert result.exit_code != 0, key
            assert key in result.output
        doc, _ = load_toml(tmp_path)
        assert "llm" not in doc

    def test_set_llm_budget_writes_an_integer(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "llm.max_requests", "5"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["llm"]["max_requests"] == 5

    @pytest.mark.parametrize(
        ("key", "section", "field"),
        [
            ("compiler.recompile_emit_assembly", "compiler", "recompile_emit_assembly"),
            ("link.tsaware", "link", "tsaware"),
        ],
    )
    def test_set_bool_rejects_a_non_boolean(
        self, tmp_path: Path, monkeypatch, key, section, field
    ) -> None:
        """A stringified flag is a flag that silently stayed off.

        ``cfg set`` takes a string, so ``yes`` would land in the TOML as the
        string "yes" and the loader would keep the default at every read.
        ``link.tsaware`` sets bit 0x8000 in DllCharacteristics; it was missing
        from ``_BOOL_CONFIG_KEYS``, so ``cfg set link.tsaware yes`` reported
        success and wrote the string "yes"; the loader then warned on every
        later run and left the bit unset. A silent success from the command
        that sets a flag is worse than a refusal.
        """
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        for bad in ("yes", "1", "on"):
            result = runner.invoke(cfg_app, ["set", key, bad])
            assert result.exit_code != 0, bad
            assert "not a boolean" in result.output
        doc, _ = load_toml(tmp_path)
        assert field not in doc.get(section, {})

    @pytest.mark.parametrize(
        ("key", "section", "field"),
        [
            ("compiler.recompile_emit_assembly", "compiler", "recompile_emit_assembly"),
            ("link.tsaware", "link", "tsaware"),
        ],
    )
    def test_set_bool_writes_a_real_boolean(
        self, tmp_path: Path, monkeypatch, key, section, field
    ) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", key, "true"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc[section][field] is True

    def test_set_bare_inventory_file_routes_to_target(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "inventory_file", "db/inv.json"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["inventory_file"] == "db/inv.json"
        assert "inventory_file" not in doc


class TestBoolConfigKeysStayInStepWithTheLoader:
    """A boolean key missing from ``_BOOL_CONFIG_KEYS`` escapes ``cfg set``.

    ``cfg set`` takes any string; without the guard a stringified boolean
    reaches the TOML and the loader rejects it later with ``ConfigError``,
    instead of ``cfg set`` refusing it at write time.
    """

    def test_every_as_bool_field_is_guarded(self) -> None:
        source = _config_source()
        fields = set(re.findall(r'_as_bool\(\s*\w+(?:\.get\(|\[)"([^"]+)"', source))
        assert fields, "no _as_bool fields found; the scan no longer matches the loader"
        assert fields <= _BOOL_CONFIG_KEYS, f"unguarded boolean keys: {fields - _BOOL_CONFIG_KEYS}"

    def test_link_tsaware_is_guarded(self) -> None:
        """``link.tsaware`` is parsed inline, not through ``_as_bool``.

        It keeps the tri-state (absent means "leave the bit alone"), so it
        cannot just call ``_as_bool``, but it is still a boolean key and
        ``cfg set`` still needs to refuse a stringified value.
        """
        source = _config_source()
        assert 'link_raw.get("tsaware")' in source
        assert "tsaware" in _BOOL_CONFIG_KEYS


class TestCLIModules:
    def test_add_module(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["module", "add", "ENGINE"])
        assert result.exit_code == 0
        assert "Added" in result.output
        doc, _ = load_toml(tmp_path)
        assert "ENGINE" in doc["targets"]["server.dll"]["origins"]

    def test_add_module_idempotent(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["module", "add", "GAME"])
        assert result.exit_code == 0
        assert "already exists" in result.output

    def test_remove_module(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["module", "remove", "ZLIB", "--force"])
        assert result.exit_code == 0
        assert "Removed" in result.output
        doc, _ = load_toml(tmp_path)
        assert "ZLIB" not in doc["targets"]["server.dll"]["origins"]

    def test_remove_module_removes_every_duplicate(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(
            tmp_path,
            SAMPLE_TOML.replace('origins = ["GAME", "ZLIB"]', 'origins = ["GAME", "ZLIB", "ZLIB"]'),
        )
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["module", "remove", "ZLIB", "--force"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert list(doc["targets"]["server.dll"]["origins"]) == ["GAME"]

    def test_remove_module_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["module", "remove", "ZLIB", "--dry-run"])
        assert result.exit_code == 0
        assert "Dry run: would" in result.output
        doc, _ = load_toml(tmp_path)
        assert "ZLIB" in doc["targets"]["server.dll"]["origins"]

    def test_remove_module_idempotent(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["module", "remove", "NONEXISTENT"])
        assert result.exit_code == 0
        assert "No changes made." in result.output and "removed" not in result.output


class TestCLISetCflags:
    def test_set_target_cflags(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app, ["module", "set-cflags", "GAME", "/O1 /Gd", "--target", "server.dll"]
        )
        assert result.exit_code == 0
        # Written under the target's COMPILER sub-table, the location
        # _merge_cflags_presets reads (the old [targets.X.cflags_presets]
        # location was a silent no-op).
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["compiler"]["cflags_presets"]["GAME"] == "/O1 /Gd"

    def test_set_global_cflags(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["module", "set-cflags", "ZLIB", "/O3"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["compiler"]["cflags_presets"]["ZLIB"] == "/O3"


# ---------------------------------------------------------------------------
# _resolve_dotted_key unit tests
# ---------------------------------------------------------------------------

from rebrew.binary.cfg import _resolve_dotted_key  # ruff: ignore[module-import-not-at-top-of-file] -- section-local import after helpers defined above


class TestResolveDottedKey:
    """Tests for greedy TOML-aware dotted key resolution."""

    def test_simple_key(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        parent, final, parts = _resolve_dotted_key(doc, "compiler.cflags")
        assert final == "cflags"
        assert parent[final] == "/O2 /Gd"

    def test_dotted_target_name(self, tmp_path: Path) -> None:
        """Key like 'targets.server.dll.arch' must resolve through 'server.dll' key."""
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        parent, final, parts = _resolve_dotted_key(doc, "targets.server.dll.arch")
        assert final == "arch"
        assert parent[final] == "x86_32"
        assert parts == ["targets", "server.dll", "arch"]

    def test_dotted_target_nested(self, tmp_path: Path) -> None:
        """Deeply nested key through dotted target name."""
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        parent, final, parts = _resolve_dotted_key(
            doc, "targets.server.dll.compiler.cflags_presets.ZLIB"
        )
        assert final == "ZLIB"
        assert parent[final] == "/O3"

    def test_missing_key_raises(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        from typer import Exit as TyperExit

        with pytest.raises(TyperExit):
            _resolve_dotted_key(doc, "nonexistent.key.path")

    def test_create_missing(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)
        doc, _ = load_toml(root)
        parent, final, _ = _resolve_dotted_key(
            doc, "new_section.sub_key.value", create_missing=True
        )
        # Parent should have been created and final key should be accessible
        assert final == "value"
        assert isinstance(parent, dict)


# ---------------------------------------------------------------------------
# Config CLI tests
# ---------------------------------------------------------------------------


class TestCLIDump:
    @pytest.mark.parametrize(
        "args", [["--format", "toml", "--json"], ["--json", "--format", "TOML"]]
    )
    def test_conflicting_formats_are_rejected_before_loading(
        self, monkeypatch: pytest.MonkeyPatch, args: list[str]
    ) -> None:
        def refuse(**kwargs: object) -> None:
            raise AssertionError("Conflicting formats must be rejected before config loading")

        monkeypatch.setattr("rebrew.binary.cfg.load_toml", refuse)
        result = runner.invoke(cfg_app, ["raw", *args])
        assert result.exit_code == 2, result.output
        assert cli_payload(result) == {
            "error": "--format toml and --json select different output formats; pass one.",
            "code": 2,
        }

    def test_dump_json(self, tmp_path: Path, monkeypatch) -> None:

        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["raw"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert "targets" in data
        assert "compiler" in data

    def test_dump_toml(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["raw", "--format", "toml"])
        assert result.exit_code == 0
        assert "[compiler]" in result.output

    def test_conflicting_formats_use_usage_kind(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["raw", "--format", "toml", "--json"])
        assert result.exit_code == 2, result.output
        import json

        envelope = json.loads(result.stderr.strip().splitlines()[-1])
        assert envelope["error"]["kind"] == "usage"

    def test_explicit_text_wins_over_json(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.app.main import app as root_app

        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(root_app, ["-o", "text", "cfg", "raw", "--json"])
        assert result.exit_code == 0, result.output
        assert "[compiler]" in result.stdout
        result = runner.invoke(root_app, ["-o", "json", "cfg", "raw", "--format", "toml"])
        assert result.exit_code == 2, result.output
        import json

        envelope = json.loads(result.stderr.strip().splitlines()[-1])
        assert envelope["error"]["kind"] == "usage"

    def test_dump_unknown_format_rejected(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["raw", "--format", "yaml"])
        assert result.exit_code != 0
        assert "Invalid value" in result.output


class TestCLIPath:
    def test_path_output(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["path"])
        assert result.exit_code == 0
        assert "rebrew-project.toml" in result.output
        assert str(tmp_path) in result.output


class TestCLIShowDottedTarget:
    def test_show_dotted_target_arch(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["show", "targets.server.dll.arch"])
        assert result.exit_code == 0
        assert "x86_32" in result.output

    def test_show_dotted_target_binary(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["show", "targets.server.dll.binary"])
        assert result.exit_code == 0
        assert "original/Server/server.dll" in result.output


class TestCLISetDottedTarget:
    def test_set_through_dotted_target(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "targets.server.dll.arch", "x86_64"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["arch"] == "x86_64"


# ---------------------------------------------------------------------------
# CRT auto-detection tests
# ---------------------------------------------------------------------------


from rebrew.config import detect_crt_sources  # ruff: ignore[module-import-not-at-top-of-file] -- section-local import after helpers defined above


class TestDetectCrtSources:
    def test_no_tools_dir(self, tmp_path: Path) -> None:
        """An absent toolchain directory yields an empty result."""
        assert detect_crt_sources(tmp_path) == {}

    def test_empty_tools_dir(self, tmp_path: Path) -> None:
        (tmp_path / "tools").mkdir()
        assert detect_crt_sources(tmp_path) == {}

    def test_msvc_6_0_detected(self, tmp_path: Path) -> None:
        """Standard msvc-6.0-win32 layout is detected."""
        crt_dir = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "CRT" / "SRC"
        crt_dir.mkdir(parents=True)
        result = detect_crt_sources(tmp_path)
        assert "MSVCRT" in result
        assert "msvc/6.0-win32" in result["MSVCRT"]

    def test_case_insensitive(self, tmp_path: Path) -> None:
        """CRT path detection is case-insensitive."""
        crt_dir = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "vc98" / "crt" / "src"
        crt_dir.mkdir(parents=True)
        result = detect_crt_sources(tmp_path)
        assert "MSVCRT" in result

    def test_msvc7_detected(self, tmp_path: Path) -> None:
        crt_dir = tmp_path / "toolchain" / "msvc" / "7.0-win32" / "crt" / "src"
        crt_dir.mkdir(parents=True)
        result = detect_crt_sources(tmp_path)
        assert "MSVCRT" in result
        assert "msvc/7.0-win32" in result["MSVCRT"]

    def test_first_match_wins(self, tmp_path: Path) -> None:
        """Only the first matching pattern per origin is returned."""
        crt1 = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "CRT" / "SRC"
        crt1.mkdir(parents=True)
        crt2 = tmp_path / "toolchain" / "msvc" / "7.0-win32" / "crt" / "src"
        crt2.mkdir(parents=True)
        result = detect_crt_sources(tmp_path)
        # msvc-6.0-win32 pattern appears first in _CRT_SOURCE_PATTERNS
        assert "msvc/6.0-win32" in result["MSVCRT"]


class TestCLIDetectCrt:
    def test_detect_crt_no_tools(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["detect-crt", "show"])
        assert result.exit_code == 0
        assert "No CRT source directories found" in result.output

    def test_detect_crt_found(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        crt_dir = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "CRT" / "SRC"
        crt_dir.mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["detect-crt", "show"])
        assert result.exit_code == 0
        assert "MSVCRT" in result.output

    def test_detect_crt_write(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        crt_dir = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "CRT" / "SRC"
        crt_dir.mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["detect-crt", "apply"])
        assert result.exit_code == 0
        assert "Added 1 path to crt_sources of target server.dll\n" in result.output
        doc, _ = load_toml(tmp_path)
        assert "crt_sources" in doc["targets"]["server.dll"]
        assert (
            doc["targets"]["server.dll"]["crt_sources"]["MSVCRT"]
            == "toolchain/msvc/6.0-win32/VC98/CRT/SRC"
        )

    def test_detect_crt_write_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        crt_dir = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "CRT" / "SRC"
        crt_dir.mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["detect-crt", "apply", "--dry-run"])
        assert result.exit_code == 0
        assert "Dry run: would" in result.output
        doc, _ = load_toml(tmp_path)
        assert "crt_sources" not in doc["targets"]["server.dll"]

    def test_detect_crt_json_empty(self, tmp_path: Path, monkeypatch) -> None:
        """--json emits a structured empty result when nothing is found."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["detect-crt", "show", "--json"])
        assert result.exit_code == 0

        payload = cli_payload(result)
        assert payload == {"crt_sources": []}

    def test_detect_crt_json_found(self, tmp_path: Path, monkeypatch) -> None:
        """--json lists detected CRT sources with their configured paths."""
        _make_project(tmp_path)
        crt_dir = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "CRT" / "SRC"
        crt_dir.mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["detect-crt", "show", "--json"])
        assert result.exit_code == 0

        payload = cli_payload(result)
        assert payload["crt_sources"] == [
            {
                "origin": "MSVCRT",
                "path": "toolchain/msvc/6.0-win32/VC98/CRT/SRC",
            }
        ]


# ---------------------------------------------------------------------------
# add-target handling of missing binaries
# ---------------------------------------------------------------------------


class TestCLIAddTargetMissingBinary:
    def test_missing_binary_refused_without_force(self, tmp_path: Path, monkeypatch) -> None:
        """add-target without --force must exit non-zero when binary is absent."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            ["target", "add", "ghost", "--binary", "original/ghost.exe"],
        )
        assert result.exit_code == 2
        combined = result.output + (result.stderr or "")
        assert "does not exist" in combined
        assert "ghost.exe" in combined
        assert "--force" in combined
        doc, _ = load_toml(tmp_path)
        assert "ghost" not in doc["targets"]

    def test_missing_binary_allowed_with_force(self, tmp_path: Path, monkeypatch) -> None:
        """add-target --force writes a stanza with default format/arch when binary missing."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            ["target", "add", "ghost", "--binary", "original/ghost.exe", "--force"],
        )
        assert result.exit_code == 0
        # A warning must be emitted
        combined = result.output + (result.stderr or "")
        assert "warning" in combined.lower()
        # Stanza written with default arch
        doc, _ = load_toml(tmp_path)
        assert "ghost" in doc["targets"]
        assert doc["targets"]["ghost"]["arch"] == "x86_32"
        assert doc["targets"]["ghost"]["format"] == "pe"

    def test_existing_binary_accepted_without_force(self, tmp_path: Path, monkeypatch) -> None:
        """When the binary exists, add-target works normally (no --force needed)."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        orig_dir = tmp_path / "original"
        orig_dir.mkdir()
        (orig_dir / "client.exe").write_bytes(b"MZ" + b"\x00" * 254)
        result = runner.invoke(
            cfg_app,
            ["target", "add", "client", "--binary", "original/client.exe", "--arch", "x86_32"],
        )
        assert result.exit_code == 0
        assert "Next: rebrew todo --target client --stats" in result.output
        doc, _ = load_toml(tmp_path)
        assert "client" in doc["targets"]


# ---------------------------------------------------------------------------
# set-compiler
# ---------------------------------------------------------------------------


class TestCLISetCompiler:
    def test_set_compiler_msvc_6_0(self, tmp_path: Path, monkeypatch) -> None:
        """set-compiler writes profile + includes/libs for known profile.

        msvc-6.0 is image-backed, so the legacy host wine command/runner are
        blanked docker-native (like init writes fresh projects).
        """
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "set-compiler", "server.dll", "msvc-6.0"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        compiler_tbl = doc["targets"]["server.dll"]["compiler"]
        assert compiler_tbl["command"] == ""
        assert compiler_tbl["runner"] == ""
        assert compiler_tbl["includes"] == "toolchain/msvc/6.0-win32/source/VC98/Include"
        assert compiler_tbl["libs"] == "toolchain/msvc/6.0-win32/source/VC98/Lib"
        # profile is the routing key every tool reads, so it must be written too
        # (the old code wrote only command/includes/libs, leaving the target on
        # the default profile with wrong flag routing).
        assert compiler_tbl["profile"] == "msvc-6.0"

    def test_set_compiler_gcc(self, tmp_path: Path, monkeypatch) -> None:
        """set-compiler writes correct gcc profile."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "set-compiler", "server.dll", "gcc-14.2.0"])
        assert result.exit_code == 0
        doc, _ = load_toml(tmp_path)
        compiler_tbl = doc["targets"]["server.dll"]["compiler"]
        assert compiler_tbl["command"] == ""  # image-backed: docker-native blank
        assert compiler_tbl["profile"] == "gcc-14.2.0"

    def test_set_compiler_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        """set-compiler --dry-run previews without writing."""
        _make_project(tmp_path)
        before = (tmp_path / "rebrew-project.toml").read_bytes()
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app, ["target", "set-compiler", "server.dll", "msvc-6.0", "--dry-run"]
        )
        assert result.exit_code == 0
        assert "Dry run: would" in result.output
        assert (tmp_path / "rebrew-project.toml").read_bytes() == before
        doc, _ = load_toml(tmp_path)
        assert "profile" not in doc["targets"]["server.dll"]["compiler"]

    def test_set_compiler_unknown_profile_rejected(self, tmp_path: Path, monkeypatch) -> None:
        """set-compiler rejects an unknown profile and names the command that lists them."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "set-compiler", "server.dll", "boguscompiler"])
        assert result.exit_code != 0
        combined = result.output + (result.stderr or "")
        assert "unknown" in combined.lower()
        assert "Run 'rebrew toolchain list' to see all." in combined

    def test_set_compiler_missing_target_rejected(self, tmp_path: Path, monkeypatch) -> None:
        """set-compiler on a non-existent target must fail."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "set-compiler", "nonexistent", "msvc-6.0"])
        assert result.exit_code == 2
        assert "Target 'nonexistent' not found" in result.output

    def test_set_compiler_overwrites_existing(self, tmp_path: Path, monkeypatch) -> None:
        """set-compiler replaces a previously set compiler stanza."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        runner.invoke(cfg_app, ["target", "set-compiler", "server.dll", "gcc-14.2.0"])
        result = runner.invoke(cfg_app, ["target", "set-compiler", "server.dll", "msvc-6.0"])
        assert result.exit_code == 0
        compiler_tbl = load_toml(tmp_path)[0]["targets"]["server.dll"]["compiler"]
        assert compiler_tbl["profile"] == "msvc-6.0"
        assert compiler_tbl["command"] == ""  # image-backed: docker-native blank

    def test_set_compiler_native_keeps_command(self, tmp_path: Path, monkeypatch) -> None:
        """set-compiler on an image-less (plugin) profile keeps its host command
        — the docker-only blank is for image-backed profiles only."""
        from rebrew.compiler import toolchain as toolchain_mod
        from rebrew.compiler.toolchain import TOOLCHAINS
        from rebrew.compiler.toolchain_spec import ToolchainSpec

        monkeypatch.setattr(
            toolchain_mod,
            "TOOLCHAINS",
            {
                **TOOLCHAINS,
                "nativecc": ToolchainSpec(name="nativecc", image=None, binary="nativecc"),
            },
        )
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["target", "set-compiler", "server.dll", "nativecc"])
        assert result.exit_code == 0
        compiler_tbl = load_toml(tmp_path)[0]["targets"]["server.dll"]["compiler"]
        assert compiler_tbl["profile"] == "nativecc"
        assert compiler_tbl["command"] == "nativecc"


class TestResolveDottedKeyEdges:
    def test_create_missing_creates_tables(self) -> None:
        from rebrew.binary.cfg import _resolve_dotted_key

        doc: dict = {}
        parent, final, parts = _resolve_dotted_key(
            doc, "targets.server.cflags", create_missing=True
        )
        assert parts == ["targets", "server", "cflags"]
        assert "targets" in doc

    def test_missing_key_errors(self) -> None:
        import pytest
        import typer

        from rebrew.binary.cfg import _resolve_dotted_key

        with pytest.raises(typer.Exit):
            _resolve_dotted_key({"existing": {}}, "missing.key")

    def test_non_dict_intermediate_errors(self) -> None:
        import pytest
        import typer

        from rebrew.binary.cfg import _resolve_dotted_key

        # "scalar.a.b" resolves "scalar" → int, then the next loop iteration
        # hits the non-dict guard.
        with pytest.raises(typer.Exit):
            _resolve_dotted_key({"scalar": 5}, "scalar.a.b")


def _write_project(tmp_path: Path, toml: str = "") -> Path:
    if not toml:
        toml = (
            '[project]\ndefault_target = "main"\n\n'
            '[targets.main]\nbinary = "test.exe"\ncompiler_command = "cl"\n'
        )
    p = tmp_path / "rebrew-project.toml"
    p.write_text(toml, encoding="utf-8")
    return p


def _invoke_cfg(tmp_path: Path, monkeypatch: object, args: list[str], toml: str = "") -> object:
    from typer.testing import CliRunner

    from rebrew.binary.cfg import app

    _write_project(tmp_path, toml)
    monkeypatch.chdir(tmp_path)
    return CliRunner().invoke(app, args)


class TestCfgCli:
    def test_list_targets(self, tmp_path: Path, monkeypatch: object) -> None:

        result = _invoke_cfg(tmp_path, monkeypatch, ["target", "list", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["items"][0]["name"] == "main"
        assert data["total"] == 1

    def test_list_targets_empty(self, tmp_path: Path, monkeypatch: object) -> None:

        result = _invoke_cfg(
            tmp_path, monkeypatch, ["target", "list", "--json"], toml="[project]\n"
        )
        assert result.exit_code == 0
        assert cli_payload(result) == {"items": [], "total": 0}

    def test_show_full_json(self, tmp_path: Path, monkeypatch: object) -> None:

        result = _invoke_cfg(tmp_path, monkeypatch, ["show", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["targets"]["main"]["binary"] == "test.exe"

    def test_show_key_json(self, tmp_path: Path, monkeypatch: object) -> None:

        result = _invoke_cfg(tmp_path, monkeypatch, ["show", "project.default_target", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["value"] == "main"

    def test_show_key_missing(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["show", "nope.key"])
        assert result.exit_code != 0
        assert "not found" in result.output

    def test_show_key_plain(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["show", "project.default_target"])
        assert result.exit_code == 0
        assert result.stdout.strip() == "main"

    def test_raw_command(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["raw"])
        assert result.exit_code == 0
        assert "main" in result.stdout

    def test_path_command(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["path"])
        assert result.exit_code == 0
        assert str(tmp_path / "rebrew-project.toml") in result.stdout

    def test_remove_target_cli(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["target", "remove", "main", "--force"])
        assert result.exit_code == 0
        assert "targets.main" not in (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")

    def test_set_cli(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["set", "project.description", "my game"])
        assert result.exit_code == 0
        assert 'description = "my game"' in (tmp_path / "rebrew-project.toml").read_text(
            encoding="utf-8"
        )

    def test_add_module_cli(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["module", "add", "ZLIB", "--target", "main"])
        assert result.exit_code == 0
        assert "ZLIB" in (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")

    def test_remove_module_cli(self, tmp_path: Path, monkeypatch: object) -> None:
        toml = '[project]\n[targets.main]\nbinary = "test.exe"\norigins = ["GAME", "ZLIB"]\n'
        result = _invoke_cfg(
            tmp_path,
            monkeypatch,
            ["module", "remove", "ZLIB", "--target", "main", "--force"],
            toml=toml,
        )
        assert result.exit_code == 0
        assert "ZLIB" not in (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")

    def test_set_cflags_cli(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["module", "set-cflags", "main", "/O1 /Gy"])
        assert result.exit_code == 0
        assert "/O1 /Gy" in (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")

    def test_detect_crt(self, tmp_path: Path, monkeypatch: object) -> None:
        tools = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "CRT" / "SRC"
        tools.mkdir(parents=True)
        (tools / "MALLOC.C").write_text("int malloc(void);\n", encoding="utf-8")
        result = _invoke_cfg(tmp_path, monkeypatch, ["detect-crt", "show"])
        assert result.exit_code == 0
        assert "MSVCRT" in result.output
        assert "toolchain/msvc/6.0-win32/VC98/CRT/SRC" in result.output


class TestCfgWriteCommandsJson:
    """Every ``cfg`` write command emits JSON, like ``add-target`` already did.

    ``set``/``set-cflags``/``set-compiler``/``path`` were the four that took
    no ``--json``, so a script driving the group got human text (or a bare
    path on stdout) and had to scrape it.
    """

    def test_path_json(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["path", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["path"] == str(tmp_path / "rebrew-project.toml")

    def test_set_json(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["set", "project.jobs", "4", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["key"] == "project.jobs"
        assert data["value"] == 4
        assert "jobs = 4" in (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8")

    def test_set_dry_run_json_writes_nothing(self, tmp_path: Path, monkeypatch: object) -> None:
        # Byte-equal, not a substring absence: a dry run that rewrote the
        # file without adding ``jobs`` still violates writes-nothing.
        toml = (
            '[project]\ndefault_target = "main"\n\n'
            '[targets.main]\nbinary = "test.exe"\ncompiler_command = "cl"\n'
        )
        result = _invoke_cfg(
            tmp_path, monkeypatch, ["set", "project.jobs", "4", "--dry-run", "--json"], toml=toml
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["dry_run"] is True
        assert (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8") == toml

    def test_set_error_json_envelope(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(tmp_path, monkeypatch, ["set", "targets.main.arch", "z80", "--json"])
        assert result.exit_code == 2
        data = cli_payload(result)
        assert data["code"] == 2
        assert "z80" in data["error"]

    def test_set_cflags_json(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(
            tmp_path, monkeypatch, ["module", "set-cflags", "ZLIB", "/O2", "--json"]
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data == {
            "scope": "compiler",
            "module": "ZLIB",
            "cflags": "/O2",
            "path": str(tmp_path / "rebrew-project.toml"),
        }

    @pytest.mark.parametrize(
        "argv",
        [
            pytest.param(
                ["module", "set-cflags", "ZLIB", "/O2", "--dry-run", "--json"],
                id="set_cflags",
            ),
            pytest.param(
                ["target", "set-compiler", "main", "msvc-6.0", "--dry-run", "--json"],
                id="set_compiler",
            ),
        ],
    )
    def test_dry_run_json_writes_nothing(
        self, tmp_path: Path, monkeypatch: object, argv: list[str]
    ) -> None:
        toml = (
            '[project]\ndefault_target = "main"\n\n'
            '[targets.main]\nbinary = "test.exe"\ncompiler_command = "cl"\n'
        )
        result = _invoke_cfg(tmp_path, monkeypatch, argv, toml=toml)
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["dry_run"] is True
        assert (tmp_path / "rebrew-project.toml").read_text(encoding="utf-8") == toml

    def test_set_compiler_json(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(
            tmp_path, monkeypatch, ["target", "set-compiler", "main", "msvc-6.0", "--json"]
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data == {
            "target": "main",
            "profile": "msvc-6.0",
            "path": str(tmp_path / "rebrew-project.toml"),
            "command": "",
            "includes": "toolchain/msvc/6.0-win32/source/VC98/Include",
            "libs": "toolchain/msvc/6.0-win32/source/VC98/Lib",
        }

    def test_set_compiler_unknown_profile_json(self, tmp_path: Path, monkeypatch: object) -> None:
        result = _invoke_cfg(
            tmp_path, monkeypatch, ["target", "set-compiler", "main", "boguscompiler", "--json"]
        )
        assert result.exit_code == 2
        data = cli_payload(result)
        assert data["code"] == 2
        assert "boguscompiler" in data["error"]


class TestCLISetCflagsDryRun:
    def test_set_cflags_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        before = (tmp_path / "rebrew-project.toml").read_bytes()
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app, ["module", "set-cflags", "GAME", "/O1", "--target", "server.dll", "--dry-run"]
        )
        assert result.exit_code == 0
        assert (tmp_path / "rebrew-project.toml").read_bytes() == before
        doc, _ = load_toml(tmp_path)
        # No per-target preset written (the dry-run must not touch the toml;
        # the global GAME preset already exists in the fixture).
        tgt = doc["targets"]["server.dll"]
        assert "GAME" not in tgt["compiler"]["cflags_presets"]


class TestSetBinsyncStateDir:
    def test_bare_key_routes_to_default_target(self, tmp_path: Path, monkeypatch) -> None:
        """`binsync_state_dir` lives under [targets.<name>]; the routing set
        omitted it, so `cfg set binsync_state_dir <dir>` wrote an ignored
        top-level key (later reported as an unrecognized top-level key)."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(cfg_app, ["set", "binsync_state_dir", "/tmp/state"])
        assert result.exit_code == 0, result.output
        doc, _ = load_toml(tmp_path)
        assert doc["targets"]["server.dll"]["binsync_state_dir"] == "/tmp/state"
        assert "binsync_state_dir" not in doc


class TestAddTargetSharedScaffold:
    def test_second_target_creates_shared_dir(self, tmp_path: Path, monkeypatch) -> None:
        """Adding a 2nd target scaffolds src/shared (one codebase, N binaries)."""
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            [
                "target",
                "add",
                "client.exe",
                "--binary",
                "original/client.exe",
                "--arch",
                "x86_32",
                "--force",
            ],
        )
        assert result.exit_code == 0
        assert (tmp_path / "src" / "shared").is_dir()
        assert "--shared" in result.output

    def test_second_target_respects_disabled_shared(self, tmp_path: Path, monkeypatch) -> None:
        """shared_dir = '' stays disabled — only the dir, never config, is touched."""
        _make_project(
            tmp_path,
            SAMPLE_TOML + '\n[project]\ndefault_target = "server.dll"\nshared_dir = ""\n',
        )
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            [
                "target",
                "add",
                "client.exe",
                "--binary",
                "original/client.exe",
                "--arch",
                "x86_32",
                "--force",
            ],
        )
        assert result.exit_code == 0
        assert not (tmp_path / "src" / "shared").exists()

    def test_second_target_dry_run_creates_nothing(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            cfg_app,
            [
                "target",
                "add",
                "client.exe",
                "--binary",
                "original/client.exe",
                "--arch",
                "x86_32",
                "--force",
                "--dry-run",
            ],
        )
        assert result.exit_code == 0
        assert not (tmp_path / "src" / "shared").exists()


class TestCLIEffective:
    def test_json_reports_env_overrides_by_name_only(self, tmp_path: Path, monkeypatch) -> None:
        """Key and endpoint both come from the environment when present."""
        _make_project(
            tmp_path,
            '[project]\ndefault_target = "server.dll"\n\n'
            + SAMPLE_TOML
            + '\n[llm]\nendpoint = "https://toml.example/v1"\napi_key = "t0ml"\n',
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("REBREW_LLM_ENDPOINT", "https://env.example/v1")
        monkeypatch.setenv("REBREW_LLM_API_KEY", "s3cret")
        with pytest.warns(ConfigWarning, match=r"\[llm\]\.api_key is set in rebrew-project\.toml"):
            result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["config"]["llm_endpoint"] == "https://env.example/v1"
        assert payload["config"]["llm_api_key"] == "***"
        assert "s3cret" not in result.stdout
        assert "REBREW_LLM_API_KEY" in payload["env_overrides"]
        assert "REBREW_LLM_MODEL" not in payload["env_overrides"]

    def test_json_names_the_project_endpoint_opt_in(self, tmp_path: Path, monkeypatch) -> None:
        """The opt-in decides where the key may go, so `effective` must name it."""
        _make_project(
            tmp_path,
            '[project]\ndefault_target = "server.dll"\n\n'
            + SAMPLE_TOML
            + '\n[llm]\nendpoint = "https://toml.example/v1"\n',
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("REBREW_LLM_API_KEY", raising=False)
        monkeypatch.setenv("REBREW_LLM_ALLOW_PROJECT_ENDPOINT", "1")
        result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 0
        assert "REBREW_LLM_ALLOW_PROJECT_ENDPOINT" in cli_payload(result)["env_overrides"]

    def test_bad_env_knob_is_reported_with_its_own_message(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A bad knob is reported here with its own message, not from inside a compile."""
        _make_project(tmp_path, '[project]\ndefault_target = "server.dll"\n\n' + SAMPLE_TOML)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "dockre")
        monkeypatch.setenv("REBREW_WINE_HEADLESS", "flase")
        result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 2
        payload = cli_payload(result)
        errors = payload["env_errors"]
        assert "dockre" in errors["REBREW_CONTAINER_RUNTIME"]
        assert "flase" in errors["REBREW_WINE_HEADLESS"]
        assert "REBREW_CONTAINER_RUNTIME" in payload["error"]

    def test_path_env_knobs_are_reported(self, tmp_path: Path, monkeypatch) -> None:
        """A wineprefix and a skills dir the code would reject are named here too."""
        _make_project(tmp_path, '[project]\ndefault_target = "server.dll"\n\n' + SAMPLE_TOML)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("REBREW_WINEPREFIX", "relative/prefix")
        monkeypatch.setenv("REBREW_SKILLS_DIR", str(tmp_path / "absent"))
        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(tmp_path / "absent"))
        monkeypatch.setenv("REBREW_PROJECTS_ROOT", str(tmp_path / "absent"))
        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", str(tmp_path / "absent"))
        result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 0
        errors = cli_payload(result)["env_errors"]
        assert "absolute" in errors["REBREW_WINEPREFIX"]
        for name in (
            "REBREW_SKILLS_DIR",
            "REBREW_FLIRT_SIGS_DIR",
            "REBREW_PROJECTS_ROOT",
            "REBREW_TOOLCHAINS_DIR",
        ):
            assert "not a directory" in errors[name], name

    def test_good_path_env_knobs_report_no_errors(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path, '[project]\ndefault_target = "server.dll"\n\n' + SAMPLE_TOML)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("REBREW_WINEPREFIX", str(tmp_path / "prefix"))
        monkeypatch.setenv("REBREW_SKILLS_DIR", str(tmp_path))
        result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 0
        assert cli_payload(result)["env_errors"] == {}

    def test_valid_env_knobs_report_no_errors(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path, '[project]\ndefault_target = "server.dll"\n\n' + SAMPLE_TOML)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "podman")
        monkeypatch.setenv("REBREW_WINE_HEADLESS", "0")
        result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 0
        assert cli_payload(result)["env_errors"] == {}

    def test_effective_reports_env_error_despite_config_failure(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """The report must survive the misconfiguration it exists to diagnose.

        Several knobs are validated during the load, so a bad value used to
        abort `cfg effective` before it could print anything. The exit code
        still signals failure; the report is what makes it actionable.
        """
        _make_project(tmp_path, '[project]\ndefault_target = "server.dll"\n\n' + SAMPLE_TOML)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("REBREW_LLM_MAX_REQUESTS", "abc")
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "dockre")
        result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 2
        payload = cli_payload(result)
        assert payload["config"] is None
        assert "REBREW_CONTAINER_RUNTIME" in payload["error"]
        assert "REBREW_LLM_MAX_REQUESTS" in payload["env_errors"]
        assert "REBREW_CONTAINER_RUNTIME" in payload["env_errors"]

    def test_effective_json_failure_is_one_document(self, tmp_path: Path, monkeypatch) -> None:
        """A failing `--json` run must not emit a second error envelope."""
        _make_project(tmp_path, '[project]\ndefault_target = "server.dll"\n\n' + SAMPLE_TOML)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("REBREW_LLM_MAX_REQUESTS", "abc")
        result = runner.invoke(cfg_app, ["effective", "--json"])
        # A second document (the error envelope) would make this raise.
        assert cli_payload(result)["code"] == 2

    def test_every_env_var_reaches_effective(self, tmp_path: Path, monkeypatch) -> None:
        """Every documented env knob is named by `cfg effective`, in force or not.

        Without this, an env knob is added (or an old one misses the list) and
        an operator debugging a project sees no trace of the variable that
        changed the run.  The set is read from the environment, so a knob
        `load_config` never reads -- `REBREW_TOOLCHAINS_DIR`,
        `REBREW_CONTAINER_RUNTIME` -- is reported too.
        """
        _make_project(tmp_path, '[project]\ndefault_target = "server.dll"\n\n' + SAMPLE_TOML)
        monkeypatch.chdir(tmp_path)
        from rebrew.config import env_knob_parsers

        known = {name for name, _ in env_knob_parsers()}
        for name in list(os.environ):
            if name.startswith("REBREW_") or name in known:
                monkeypatch.delenv(name, raising=False)
        knobs = {
            "REBREW_RECOMPILE_URL": "http://localhost:8000",
            "REBREW_LLM_API_KEY": "s3cret",
            "REBREW_TOOLCHAINS_DIR": str(_dir(tmp_path / "toolchains")),
            "REBREW_CONTAINER_RUNTIME": "podman",
            "REBREW_SKILLS_DIR": str(_dir(tmp_path / "skills")),
        }
        for name, value in knobs.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setenv("GH_TOKEN", "not-a-rebrew-knob")
        monkeypatch.setenv("FORCE_COLOR", "0")
        with pytest.warns(ConfigWarning, match=r"api_key is set but .*endpoint is empty"):
            result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 0
        assert "s3cret" not in result.stdout
        assert cli_payload(result)["env_overrides"] == sorted([*knobs, "GH_TOKEN", "FORCE_COLOR"])

    def test_toml_value_used_without_env(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.config import env_knob_parsers

        known = {name for name, _ in env_knob_parsers()}
        for name in list(os.environ):
            if name.startswith("REBREW_") or name in known:
                monkeypatch.delenv(name, raising=False)
        _make_project(
            tmp_path,
            '[project]\ndefault_target = "server.dll"\n\n'
            + SAMPLE_TOML
            + '\n[llm]\nendpoint = "https://toml.example/v1"\napi_key = "t0ml"\n',
        )
        monkeypatch.chdir(tmp_path)
        with pytest.warns(ConfigWarning, match=r"\[llm\]\.api_key is set in rebrew-project\.toml"):
            result = runner.invoke(cfg_app, ["effective", "--json"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["config"]["llm_endpoint"] == "https://toml.example/v1"
        assert payload["config"]["llm_api_key"] == "***"
        assert payload["env_overrides"] == []


# ---------------------------------------------------------------------------
# Concurrent writers
# ---------------------------------------------------------------------------


class TestConfigWriteLock:
    """Every rebrew-project.toml writer holds one read-modify-write lock.

    Each of these subcommands parses the whole document, edits its own keys,
    and serializes its own parse, so two of them interleaving each publish the
    other's parse plus their own edit and one side's change vanishes with no
    error.  ``rebrew.config.project_toml_lock`` exists for exactly that, and
    ``rebrew intake``, ``lint --fix`` and ``doctor --fix`` already take it.
    """

    def test_a_second_writer_does_not_drop_the_first_edit(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Two concurrent cfg writes to disjoint keys: both edits must land.

        The first writer parks inside the lock just after its read; the second
        must wait for it rather than parse a document the first is about to
        replace.  Without the lock the second's replace publishes its own
        parse, which has no PNG module, and the first writer's edit is gone
        with no error and no trace.
        """
        import contextlib
        import threading

        from rebrew.binary import cfg as cfg_mod

        _make_project(tmp_path, SAMPLE_TOML)
        monkeypatch.chdir(tmp_path)

        first_inside = threading.Event()
        release_first = threading.Event()
        errors: list[BaseException] = []

        real_load = cfg_mod.load_toml

        # Set when the second writer reaches the lock or, lock-free, the load.
        second_arrived = threading.Event()
        real_lock = cfg_mod.project_toml_lock

        @contextlib.contextmanager
        def _signalling_lock(root: Path | str) -> Generator[Path]:
            if threading.current_thread().name == "second":
                second_arrived.set()
            with real_lock(root) as held:
                yield held

        monkeypatch.setattr(cfg_mod, "project_toml_lock", _signalling_lock)

        def _slow_load(root=None, *, json_mode: bool = False):
            if threading.current_thread().name == "second":
                second_arrived.set()
            # Only the add-module writer stalls, and only the first time.
            if threading.current_thread().name == "first" and not first_inside.is_set():
                doc, path = real_load(root, json_mode=json_mode)
                first_inside.set()
                release_first.wait(5)
                return doc, path
            return real_load(root, json_mode=json_mode)

        monkeypatch.setattr(cfg_mod, "load_toml", _slow_load)

        def _first() -> None:
            # The public entry point, so the lock is taken here.
            cfg_mod.add_module("PNG", target="server.dll", dry_run=False, json_output=False)

        def _second() -> None:
            cfg_mod.set_value("compiler.cflags", "/O2 /Gd /MT", dry_run=False, json_output=False)

        errors_lock = threading.Lock()

        def _run(fn, name: str) -> threading.Thread:
            def _wrapper() -> None:
                try:
                    fn()
                except BaseException as exc:
                    with errors_lock:
                        errors.append(exc)

            t = threading.Thread(target=_wrapper, name=name)
            t.start()
            return t

        from thread_util import join_all

        t1 = _run(_first, "first")
        assert first_inside.wait(5), "first writer never reached the load"
        t2 = _run(_second, "second")
        # With the lock the second writer now waits on it; without it it has read
        # the document the first writer is about to replace, so one edit is lost.
        assert second_arrived.wait(5), "second writer never reached the lock or the load"
        release_first.set()
        join_all([t1, t2], timeout=5)

        assert not errors, errors
        doc = tomlkit.parse((tmp_path / "rebrew-project.toml").read_text(encoding="utf-8"))
        assert doc["compiler"]["cflags"] == "/O2 /Gd /MT"
        assert "PNG" in list(doc["targets"]["server.dll"]["origins"])

    def test_the_writers_take_the_shared_project_lock(self) -> None:
        """Static check: each cfg writer's body is inside project_toml_lock."""
        import inspect

        from rebrew.binary import cfg as cfg_mod

        for name in (
            "add_target",
            "remove_target",
            "set_value",
            "add_module",
            "remove_module",
            "set_cflags",
            "set_compiler",
            "detect_crt",
        ):
            source = inspect.getsource(getattr(cfg_mod, name))
            assert "project_toml_lock" in source, f"{name} writes without the lock"


def test_set_removed_marker_key_does_not_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _make_project(tmp_path)
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "rebrew-project.toml"
    before = path.read_bytes()
    result = runner.invoke(cfg_app, ["set", "marker", "SERVER"])
    assert result.exit_code != 0
    assert "marker was replaced by module" in result.output
    assert path.read_bytes() == before


class TestSourceRootEdits:
    @pytest.mark.parametrize("key", ["project.shared_dir", "shared_dir"])
    @pytest.mark.parametrize("dry_run", [False, True])
    @pytest.mark.parametrize("json_mode", [False, True])
    def test_set_rejects_shared_directory_outside_metadata_root(
        self, tmp_path: Path, monkeypatch, json_mode: bool, dry_run: bool, key: str
    ) -> None:
        from source_util import write_store_fixture

        (tmp_path / "src" / "game").mkdir(parents=True)
        write_store_fixture(tmp_path / "src" / "rebrew-functions.toml", "")
        root = _make_project(
            tmp_path,
            """[project]
default_target = "game"
shared_dir = "src/shared"
[targets.game]
binary = "game.exe"
reversed_dir = "src/game"
""",
        )
        monkeypatch.chdir(root)
        path = root / "rebrew-project.toml"
        before = path.read_bytes()
        before_stat = path.stat()
        args = ["set", key, "shared"]
        if dry_run:
            args.append("--dry-run")
        if json_mode:
            args.append("--json")
        result = runner.invoke(cfg_app, args)
        assert result.exit_code != 0
        assert path.read_bytes() == before
        assert path.stat().st_mtime_ns == before_stat.st_mtime_ns
        assert path.stat().st_mode == before_stat.st_mode
        assert "move the store to the project root" in result.output
        assert "move the directory under the store" in result.output

    def test_set_compiler_repairs_broken_profile(self, tmp_path: Path, monkeypatch) -> None:
        root = _make_project(
            tmp_path, TOML_WITH_DEFAULT_TARGET + '[compiler]\nprofile = "broken"\n'
        )
        monkeypatch.chdir(root)
        result = runner.invoke(cfg_app, ["target", "set-compiler", "client", "msvc-6.0"])
        assert result.exit_code == 0, result.output
        doc, _ = load_toml(root)
        assert doc["targets"]["client"]["compiler"]["profile"] == "msvc-6.0"

    @pytest.mark.parametrize(
        ("key", "value"),
        [
            ("shared_dir", "src/common"),
            ("shared_dir", ""),
            ("targets.server.dll.reversed_dir", "src/renamed"),
        ],
    )
    def test_valid_source_edits_remain_writable(
        self, tmp_path: Path, monkeypatch, key: str, value: str
    ) -> None:
        root = _make_project(tmp_path)
        monkeypatch.chdir(root)
        result = runner.invoke(cfg_app, ["set", key, value, "--json"])
        assert result.exit_code == 0, result.output
        doc, _ = load_toml(root)
        if key == "shared_dir":
            assert doc["project"]["shared_dir"] == value
        else:
            assert doc["targets"]["server.dll"]["reversed_dir"] == value
