"""Tests for the rebrew blocker CLI, the programmatic BLOCKER writer."""

import re
lazy from pathlib import Path

from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner


def _mock_cfg(tmp_path: Path, monkeypatch) -> None:
    """Patch load_config / require_config to return a fake cfg rooted at tmp_path."""
    from types import SimpleNamespace

    cfg = SimpleNamespace(
        root=tmp_path,
        reversed_dir=tmp_path / "reversed",
        metadata_dir=tmp_path,
        module="SERVER",
        compiler_profile="msvc-6.0",
    )
    # Used by metadata helpers + resolve_source_arg scan
    import rebrew.blocker as blk
    import rebrew.cli as cli_mod

    monkeypatch.setattr(cli_mod, "load_config", lambda **kw: cfg)
    monkeypatch.setattr(blk, "require_config", lambda **kw: cfg)
    # Also patch the source scan helpers to see the fake reversed dir
    return cfg


def _write_annotated_source(cfg, name: str = "a") -> None:
    """Seed one annotated function at 0x401000 in the fake reversed dir."""
    cfg.reversed_dir.mkdir()
    write_source(
        cfg.reversed_dir / f"{name}.c",
        f"/* ADDRESS: SERVER 0x401000 */\nint {name}(){{return 0;}}\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x401000": {"kind": "FUNCTION"}},
    )


class TestBlockerSet:
    def test_set_by_file_writes_toml(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        src_dir = cfg.reversed_dir
        src_dir.mkdir()
        f = src_dir / "foo.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x401000 */\nint foo(){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x401000": {"kind": "FUNCTION"}},
        )
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", str(f), "needs RE structs"])
        assert res.exit_code == 0, res.output
        entry = meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER")
        assert entry.get("blocker") == "needs RE structs"

    def test_set_by_va(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg, name="foo")
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", "0x401000", "SEH helper"])
        assert res.exit_code == 0, res.output
        assert meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER").get("blocker") == "SEH helper"

    def test_set_with_delta(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", "0x401000", "x", "--delta", "16"])
        assert res.exit_code == 0, res.output
        entry = meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER")
        assert entry.get("blocker_delta") == 16

    def test_set_hex_delta(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", "0x401000", "x", "--delta", "0x10"])
        assert res.exit_code == 0
        assert meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER").get("blocker_delta") == 16

    def test_set_leading_zero_delta_is_decimal(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", "0x401000", "x", "--delta", "010"])
        assert res.exit_code == 0, res.output
        assert meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER").get("blocker_delta") == 10

    def test_set_underscored_delta_rejected(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", "0x401000", "x", "--delta", "1_0"])
        assert res.exit_code != 0, res.output
        assert "blocker_delta" not in meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER")

    def test_set_nfd_at_char_limit(self, tmp_path: Path, monkeypatch) -> None:
        """The 2000-char limit counts NFC code points, not raw code points.

        ``within_char_limit`` is the documented unit for every character
        limit; an NFD spelling of 2000 characters is at the limit and must
        be accepted, one NFC character past it refused.
        """
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", "0x401000", "e\u0301" * 2000])
        assert res.exit_code == 0, res.output
        assert (
            meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER").get("blocker") == "e\u0301" * 2000
        )
        res = CliRunner().invoke(app, ["set", "0x401000", "e\u0301" * 2001])
        assert res.exit_code != 0, res.output
        assert (
            meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER").get("blocker") == "e\u0301" * 2000
        )

    def test_set_dry_run_no_write(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", "0x401000", "should not persist", "--dry-run"])
        assert res.exit_code == 0
        assert "blocker" not in meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER")


class TestBlockerClear:
    def test_clear(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        CliRunner().invoke(app, ["set", "0x401000", "to clear", "--delta", "3"])
        assert meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER").get("blocker")
        res = CliRunner().invoke(app, ["clear", "0x401000"])
        assert res.exit_code == 0
        entry = meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER")
        assert "blocker" not in entry and "blocker_delta" not in entry

    def test_clear_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.metadata.functions as meta

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        CliRunner().invoke(app, ["set", "0x401000", "keep"])
        res = CliRunner().invoke(app, ["clear", "0x401000", "--dry-run"])
        assert res.exit_code == 0
        assert meta.get_entry(cfg.metadata_dir, 0x401000, "SERVER").get("blocker") == "keep"


class TestBlockerShow:
    def test_show_json(self, tmp_path: Path, monkeypatch) -> None:

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        CliRunner().invoke(app, ["set", "0x401000", "hello", "--delta", "7"])
        res = CliRunner().invoke(app, ["show", "0x401000", "--json"])
        assert res.exit_code == 0
        data = cli_payload(res)
        assert data["blocker"] == "hello"
        assert data["blocker_delta"] == 7
        assert "  Delta: 7 B\n" in CliRunner().invoke(app, ["show", "0x401000"]).output


class TestBlockerJson:
    def test_set_json(self, tmp_path: Path, monkeypatch) -> None:

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        res = CliRunner().invoke(app, ["set", "0x401000", "j", "--json"])
        assert res.exit_code == 0
        data = cli_payload(res)
        assert data["written"] is True
        assert data["blocker"] == "j"


class TestBlockerShowProvenance:
    """`blocker show` reports the row's last write, not just its blocker."""

    def test_show_reports_the_provenance_pair(self, tmp_path: Path) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch

        from rebrew.blocker import app
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "blocker", "struct diff", "SERVER", updated_by="diff")
        cfg = SimpleNamespace(
            metadata_dir=tmp_path, module="SERVER", root=tmp_path, target_name="SERVER"
        )
        runner = CliRunner()
        with (
            patch("rebrew.blocker.require_config", return_value=cfg),
            patch("rebrew.blocker.resolve_function", return_value=("SERVER", 0x1000)),
        ):
            result = runner.invoke(app, ["show", "0x1000"])
        assert result.exit_code == 0, result.output
        assert re.search(r"Last write: \S+ \S+ UTC by diff\n", result.output)

    def test_a_bracketed_operand_stays_in_the_text(self, tmp_path: Path, monkeypatch) -> None:
        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        from rebrew.blocker import app

        text = "original stores [ebp-4] twice"
        preview = CliRunner().invoke(app, ["set", "0x401000", text, "--dry-run"])
        assert text in preview.output
        CliRunner().invoke(app, ["set", "0x401000", text])
        assert text in CliRunner().invoke(app, ["show", "0x401000"]).output


class TestResolveFunction:
    def test_unmatched_explicit_va_keeps_va_and_file_module(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        from rebrew.blocker import resolve_function

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        assert resolve_function(cfg, str(cfg.reversed_dir / "a.c"), "0x402000", False) == (
            "SERVER",
            0x402000,
        )

    def test_source_without_va_uses_its_annotation(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.blocker import resolve_function

        cfg = _mock_cfg(tmp_path, monkeypatch)
        _write_annotated_source(cfg)
        assert resolve_function(cfg, str(cfg.reversed_dir / "a.c"), None, False) == (
            "SERVER",
            0x401000,
        )
