"""Tests for ``rebrew verify --text``, the .text placement gate.

``audit_text`` classification is covered in ``rebrew.text_audit``'s tests.
These cover verify integration: the flag defaults off, an aligned build
passes, a misplaced function fails in human and ``--json`` output, and the
JSON payload carries the text verdict block.
"""

from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.cli import EXIT_ERROR, EXIT_MISMATCH


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        root=tmp_path,
        target_name="SERVER",
        target_binary=tmp_path / "fake.dll",
        reversed_dir=tmp_path / "src",
        metadata_dir=tmp_path,
        db_dir=tmp_path / "db",
        default_jobs=2,
        compiler_command="wine CL.EXE",
        compiler_runner="docker",
        base_cflags="/O2",
        compiler_includes="",
        compiler_libs="",
        source_ext=".c",
    )


def _ann(va: int) -> object:
    from rebrew.metadata.bindings import SourceBinding

    return SourceBinding(
        va=va,
        name="my_func",
        symbol="_my_func",
        module="SERVER",
        status="STUB",
        size=64,
        kind="FUNCTION",
        filepath="f.c",
    )


def _patch_flow(monkeypatch: pytest.MonkeyPatch, cfg: SimpleNamespace) -> None:
    monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
    monkeypatch.setattr(
        "rebrew.verify.cli.prepare_entries",
        lambda cfg, full, json_output, context=None: (
            [_ann(0x1000)],
            1,
            0,
            [],
            [],
            0,
            [],
            [],
            [],
            0,
            {},
        ),
    )
    monkeypatch.setattr("rebrew.verify.cli.run_verification", lambda *a, **k: (0, 0, [], [], []))
    monkeypatch.setattr("rebrew.verify.cache.load_baseline", lambda cfg: (None, None))
    monkeypatch.setattr("rebrew.verify.cli.save_verify_cache", lambda *a, **k: None)
    monkeypatch.setattr("rebrew.verify.cli._apply_or_preview_status", lambda *a, **k: None)


def _patch_text(
    monkeypatch: pytest.MonkeyPatch,
    *,
    expected: dict[str, int] | None = None,
    actual: dict[str, int] | None = None,
) -> None:
    monkeypatch.setattr(
        "rebrew.verify.cli.expected_text_functions",
        lambda cfg, **_kw: dict(expected if expected is not None else {"f": 0x1000}),
    )
    monkeypatch.setattr(
        "rebrew.text_audit.collect_actual_vas",
        lambda root, built: dict(actual if actual is not None else {"f": 0x1000}),
    )


def _make_built(tmp_path: Path) -> Path:
    built = tmp_path / "build" / "SERVER"
    built.parent.mkdir(parents=True, exist_ok=True)
    built.write_bytes(b"MZ")
    return built


@pytest.mark.parametrize("fingerprint", [b"", b" \n", b"\xff", b"not-a-digest"])
def test_verify_whole_binary_refuses_a_bad_layout_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fingerprint: bytes
) -> None:
    from bin_util import make_pe

    from rebrew.verify.cli import app

    cfg = _cfg(tmp_path)
    _patch_flow(monkeypatch, cfg)
    binary = make_pe(b"\x90\xc3")
    cfg.target_binary.write_bytes(binary)
    _make_built(tmp_path).write_bytes(binary)
    layout = cfg.root / "layout" / cfg.target_name / "layout.fingerprint"
    layout.parent.mkdir(parents=True)
    layout.write_bytes(fingerprint)

    result = CliRunner().invoke(app, ["--whole-binary", "--json"])
    assert result.exit_code == EXIT_MISMATCH, result.output
    whole = cli_payload(result)["whole_binary"]
    assert whole["file"]["match"] is True
    assert whole["match"] is False
    assert whole["layout"]["status"] == "unreadable"
    assert "layout.fingerprint" in whole["layout"]["error"]


class TestVerifyText:
    @pytest.mark.parametrize("explicit", [False, True])
    def test_link_map_precedes_object_walk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, explicit: bool
    ) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        _patch_text(monkeypatch, expected={"f": 0x1000, "_hidden": 0x1010, "hook": 0x1020})
        built = _make_built(tmp_path)
        link_map = tmp_path / "explicit.map" if explicit else built.with_suffix(".map")
        link_map.write_text(
            " 0001:00000000 _f 00001000 f first.obj\n"
            " 0001:00000010 __hidden 00001010 f first.obj\n"
            " 0001:00000020 _hook@8 00001020 f second.obj\n"
        )

        def refuse_object_walk(*args: object) -> dict[str, int]:
            raise AssertionError("The available map is the placement authority")

        monkeypatch.setattr("rebrew.text_audit.collect_actual_vas", refuse_object_walk)
        args = ["--text", "--json"]
        if explicit:
            args += ["--link-map", str(link_map)]
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        text = cli_payload(result)["text"]
        assert (text["found"], text["correct"], text["misplaced"], text["missing"]) == (3, 3, 0, 0)
        assert text["linked"]["placement"] == str(link_map)

    def test_link_map_drift_is_not_hidden_by_matching_objects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        _patch_text(
            monkeypatch, actual={"f": 0x1000, "g": 0x2000}, expected={"f": 0x1000, "g": 0x2000}
        )
        built = _make_built(tmp_path)
        built.with_suffix(".map").write_text(
            " 0001:00000010 _f 00001010 f first.obj\n 0002:00000000 _g 00002000 first.obj\n"
        )
        result = CliRunner().invoke(app, ["--text", "--json"])
        assert result.exit_code == EXIT_MISMATCH
        text = cli_payload(result)["text"]
        assert (text["correct"], text["misplaced"], text["missing"]) == (0, 1, 1)
        assert text["misplaced_list"][0]["delta"] == 16

    def test_flag_off_by_default(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Without --text no placement check runs and the report carries null."""
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0
        assert cli_payload(result)["text"] is None

    def test_aligned_build_passes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        _patch_text(monkeypatch)
        _make_built(tmp_path)
        result = CliRunner().invoke(app, ["--text", "--json"])
        assert result.exit_code == 0
        text = cli_payload(result)["text"]
        assert text["functions"] == 1
        assert text["correct"] == 1
        assert text["misplaced"] == 0
        assert text["misplaced_list"] == []

    def test_misplaced_fails_gate(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        _patch_text(monkeypatch, actual={"f": 0x1010})
        _make_built(tmp_path)
        result = CliRunner().invoke(app, ["--text", "--json"])
        assert result.exit_code == EXIT_MISMATCH
        text = cli_payload(result)["text"]
        assert text["misplaced"] == 1
        assert text["misplaced_list"] == [
            {
                "symbol": "f",
                "status": "MISPLACED",
                "expected": "0x1000",
                "actual": "0x1010",
                "delta": 16,
            }
        ]

    def test_json_carries_text_verdicts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The payload shape mirrors text-audit: counts plus the bad-row list."""
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        _patch_text(
            monkeypatch,
            expected={"f": 0x1000, "g": 0x2000},
            actual={"f": 0x1000},
        )
        _make_built(tmp_path)
        result = CliRunner().invoke(app, ["--text", "--json"])
        assert result.exit_code == EXIT_MISMATCH
        text = cli_payload(result)["text"]
        # The linked-EXACT block rides along; with no RELOC rows it promotes nothing.
        linked = text.pop("linked")
        assert (linked["candidates"], linked["promoted"]) == (0, 0)
        assert text == {
            "functions": 2,
            "found": 1,
            "correct": 1,
            "misplaced": 0,
            "missing": 1,
            "misplaced_list": [
                {
                    "symbol": "g",
                    "status": "MISSING",
                    "expected": "0x2000",
                    "actual": None,
                    "delta": None,
                }
            ],
        }

    def test_all_missing_fails_gate(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        _patch_text(monkeypatch, actual={})
        _make_built(tmp_path)
        result = CliRunner().invoke(app, ["--text", "--json"])
        assert result.exit_code == EXIT_MISMATCH
        text = cli_payload(result)["text"]
        assert (text["found"], text["missing"]) == (0, 1)

    def test_human_output_lists_misplaced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        _patch_text(monkeypatch, actual={"f": 0x1010})
        _make_built(tmp_path)
        result = CliRunner().invoke(app, ["--text"])
        assert result.exit_code == EXIT_MISMATCH
        assert "0 at the reference address, 1 at another" in result.output
        assert ["Symbol", "Reference", "Built", "Shift"] in [
            line.split() for line in result.output.splitlines()
        ]

    def test_missing_built_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        _patch_flow(monkeypatch, cfg)
        _patch_text(monkeypatch)
        result = CliRunner().invoke(app, ["--text"])
        assert result.exit_code == EXIT_ERROR
        assert "build the project first" in " ".join(result.output.split())
