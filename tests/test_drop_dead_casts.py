"""Redundant cast plans preserve the typed AST in every enabled target."""

from typing import Any
from unittest.mock import patch
lazy import shutil
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.config import ProjectConfig
from rebrew.source import dead_casts
from rebrew.source.rewrite_gate import apply_verified_rewrite, reviewed_link_check

pytestmark = pytest.mark.skipif(shutil.which("clang") is None, reason="requires Clang")


class TestConstantSites:
    def test_overlong_line_and_column_are_outside_the_source(self) -> None:
        from rebrew.source.dead_casts import _constant_sites

        raw = b"int x;\nint y;\n"
        for spec in ("9" * 5000 + ":1=FOO", "1:" + "9" * 5000 + "=FOO"):
            with pytest.raises(ValueError, match="constant position outside the source"):
                _constant_sites(raw, [spec])


class TestClangOperand:
    def test_dash_led_source_name_is_an_operand(self, tmp_path: Path) -> None:
        from rebrew.source.dead_casts import _clang_ast
        from rebrew.utils import argv_operand

        assert argv_operand(Path("-oEvil.c")) == "./-oEvil.c"
        seen: list[str] = []

        def fake_run(argv: list[str], **_kwargs: object) -> object:
            seen.append(str(argv[-1]))
            import json as _j

            return type(
                "P",
                (),
                {
                    "returncode": 0,
                    "stdout": _j.dumps({"kind": "TranslationUnitDecl"}).encode(),
                    "stderr": b"",
                },
            )()

        with patch("rebrew.source.dead_casts.run_process_group", fake_run):
            _clang_ast("clang", tmp_path, Path("-oEvil.c"), ())
        assert seen == ["./-oEvil.c"]


class TestDeadCasts:
    @pytest.fixture(autouse=True)
    def _one_clang_run_per_input(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Parse each source text once per flag set.

        A test's preview, refused apply, apply and re-check parse the same texts, and every Clang run
        costs 40 ms.
        """
        parse = dead_casts._clang_ast
        parsed: dict[tuple[Any, ...], dict[str, Any]] = {}

        def once(
            clang: str, root: Path, path: Path, flags: tuple[str, ...], overlay: Path | None = None
        ) -> dict[str, Any]:
            text = root / path if overlay is None else overlay.with_name("candidate.c")
            headers = tuple((h, h.read_bytes()) for h in sorted(tmp_path.rglob("*.h")))
            key = (clang, root, path, flags, overlay is None, text.read_bytes(), headers)
            if key not in parsed:
                parsed[key] = parse(clang, root, path, flags, overlay)
            return parsed[key]

        monkeypatch.setattr(dead_casts, "_clang_ast", once)

    def test_fixed_array_bound_and_copy_report(self, tmp_path: Path) -> None:
        path = tmp_path / "unit.c"
        body = "int count(int n) { int copy = n; return copy < 8 && entries[n][0]; }"
        original = "static int entries[8][2];\nint *other;\n" + body + "\n"
        path.write_text(original)
        (tmp_path / "rebrew-project.toml").write_text("[targets.main]\n")
        cfg = ProjectConfig(
            root=tmp_path,
            reversed_dir=tmp_path,
            target_name="main",
            module="MAIN",
        )
        site = f"3:{body.index('8') + 1}"
        args = ["source", "simplify", str(path), "--json"]
        with (
            patch("rebrew.source.dead_casts.require_config", return_value=cfg),
            patch("rebrew.source.dead_casts.load_config", return_value=cfg),
        ):
            preview = CliRunner().invoke(app, [*args, "--array-bound", site + "=entries"])
            assert preview.exit_code == 0, (preview.output, preview.exception)
            assert "(int)(sizeof(entries) / sizeof(*entries))" in cli_payload(preview)["diff"]
            rejected = CliRunner().invoke(app, [*args, "--array-bound", site + "=other"])
            assert rejected.exit_code == 2 and "lacks a matching typed integer" in rejected.output
            report = CliRunner().invoke(app, [*args, "--copies"])
            assert report.exit_code == 0, (report.output, report.exception)
            payload = cli_payload(report)
            assert "input_digest" not in payload and payload["items"][0]["name"] == "copy"
            assert payload["items"][0]["source_name"] == "n"
        assert path.read_text() == original

    def test_named_constants_require_same_value_and_type_across_targets(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "flags.c"
        body = "int select_flag(int flags) { return (flags & 8) | 2U; }"
        original = (
            "enum { FLAG = 8, WRONG_TYPE = 2 };\n"
            "#define READY 2U\n"
            "#ifdef SECOND\n#define MAYBE 4\n#else\n#define MAYBE 8\n#endif\n" + body + "\n"
        )
        path.write_text(original)
        (tmp_path / "rebrew-project.toml").write_text("[targets.first]\n[targets.second]\n")
        first = ProjectConfig(
            root=tmp_path, reversed_dir=tmp_path, target_name="first", module="ONE"
        )
        second = ProjectConfig(
            root=tmp_path,
            reversed_dir=tmp_path,
            target_name="second",
            module="TWO",
            defines=["SECOND"],
        )
        flag = f"8:{body.index('8') + 1}"
        ready = f"8:{body.index('2U') + 1}"
        args = ["source", "simplify", str(path), "--json", "--dry-run"]
        with (
            patch("rebrew.source.dead_casts.require_config", return_value=first),
            patch("rebrew.source.dead_casts.load_config", side_effect=[first, second] * 3),
        ):
            report = CliRunner().invoke(
                app, [*args, "--constant", flag + "=FLAG", "--constant", ready + "=READY"]
            )
            assert report.exit_code == 0, (report.output, report.exception)
            assert "return (flags & FLAG) | READY;" in cli_payload(report)["diff"]
            for request in (flag + "=MAYBE", ready + "=WRONG_TYPE"):
                rejected = CliRunner().invoke(app, [*args, "--constant", request])
                assert rejected.exit_code == 2, (rejected.output, rejected.exception)
                assert "lacks a matching typed integer" in rejected.output
        assert path.read_text() == original

    def test_simplify_shares_a_plan_across_windows_and_elf(self, tmp_path: Path) -> None:
        path = tmp_path / "unit.c"
        original = (
            "#define HOLD(x) ((x))\n"
            "int initializer = (1);\n"
            "volatile int observed;\n"
            "int read(int *p, int x) {\n"
            "    int n = ((x));\n"
            "    return *& (n) + *(p + 2) + *(p + (x)) + (x + 2) * n + HOLD(x) + *&observed;\n"
            "}\n"
            "int *same(int *p) { return &*p; }\n"
            "int comment(int n) { return (/* retained */ n); }\n"
            "int compare(int n) { return !(n == 0) && !(n < 5); }\n"
        )
        path.write_text(original)
        (tmp_path / "rebrew-project.toml").write_text("[targets.win]\n[targets.elf]\n")
        win = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, target_name="win", module="WIN")
        elf = ProjectConfig(
            root=tmp_path,
            reversed_dir=tmp_path,
            target_name="elf",
            module="ELF",
            binary_format="elf",
            arch="x86_64",
            compiler_profile="gcc-14.2.0",
        )
        measurements = {
            (path, target, va): {"status": "EXACT", "symbol": symbol}
            for target in ("win", "elf")
            for va, symbol in ((0x401000, "read"), (0x401010, "same"), (0x401020, "compare"))
        }
        args = ["source", "simplify", str(path), "--json"]
        partial = {key: value for key, value in measurements.items() if key[1] == "win"}
        with (
            patch("rebrew.source.dead_casts.require_config", return_value=win),
            patch("rebrew.source.dead_casts.load_config", side_effect=[win, elf] * 4),
            patch(
                "rebrew.source.rewrite_gate._measure",
                side_effect=[partial, measurements, measurements],
            ) as measure,
        ):
            preview = CliRunner().invoke(app, [*args, "--dry-run"])
            assert preview.exit_code == 0, (preview.output, preview.exception)
            report = cli_payload(preview)
            assert report["total"] == 6, report
            assert "+    int n = x;" in report["diff"]
            assert "+    return n + p[2] + p[x]" in report["diff"]
            assert path.read_text() == original
            rejected = CliRunner().invoke(app, [*args, "--expected-digest", report["input_digest"]])
            assert rejected.exit_code == 2 and "no native comparison for elf" in rejected.output
            assert path.read_text() == original
            applied = CliRunner().invoke(app, [*args, "--expected-digest", report["input_digest"]])
            assert applied.exit_code == 0, (applied.output, applied.exception)
            assert cli_payload(applied)["native_verified"]
            assert measure.call_count == 3
            repeated = CliRunner().invoke(app, [*args, "--check"])
            assert repeated.exit_code == 0, (repeated.output, repeated.exception)
        after = path.read_text()
        assert "(x + 2) * n + HOLD(x) + *&observed" in after
        assert "(/* retained */ n)" in after
        assert "initializer = (1)" in after
        assert "return (n != 0) && !(n < 5);" in after

    def test_link_check_refusal_rolls_back_source(self, tmp_path: Path) -> None:
        path = tmp_path / "unit.c"
        script = tmp_path / "check-link.sh"
        original = b"int f(void) { return (int)1; }\n"
        candidate = b"int f(void) { return 1; }\n"
        path.write_bytes(original)
        script.write_text("#!/bin/sh\n[ -f unit.c ] || exit 99\nexit 7\n")
        script.chmod(0o755)
        (tmp_path / "rebrew-project.toml").write_text("[targets.main]\n")
        with (
            patch("rebrew.source.rewrite_gate._measure", return_value={}),
            pytest.raises(ValueError, match=r"linked-image check failed \(exit 7\)"),
        ):
            apply_verified_rewrite(
                tmp_path,
                tmp_path,
                {path: (original, candidate)},
                [path],
                link_check=reviewed_link_check(tmp_path, script, True),
            )
        assert path.read_bytes() == original

    def test_change_to_watched_header_rolls_back_only_the_rewrite(self, tmp_path: Path) -> None:
        path, header, script = (tmp_path / name for name in ("unit.c", "api.h", "check-link.sh"))
        original = b"int f(void) { return (1); }\n"
        path.write_bytes(original)
        header.write_text("/* original */\n")
        script.write_text("#!/bin/sh\nprintf '/* concurrent edit */\\n' > api.h\n")
        script.chmod(0o755)
        (tmp_path / "rebrew-project.toml").write_text("[targets.main]\n")
        with (
            patch("rebrew.source.rewrite_gate._measure", return_value={}),
            pytest.raises(ValueError, match="read-only inputs changed.*Restored unit.c"),
        ):
            apply_verified_rewrite(
                tmp_path,
                tmp_path,
                {path: (original, b"int f(void) { return 1; }\n")},
                [path],
                link_check=reviewed_link_check(tmp_path, script, True),
                watch={header},
            )
        assert path.read_bytes() == original
        assert header.read_text() == "/* concurrent edit */\n"

    def test_native_gate_restores_exact_source_bytes(self, tmp_path: Path) -> None:
        path = tmp_path / "unit.c"
        header = tmp_path / "record.h"
        original = b"int f(int x) { return (int)x; }\r\n"
        candidate = b"int f(int x) { return x; }\r\n"
        path.write_bytes(original)
        (tmp_path / "rebrew-project.toml").write_text("[targets.main]\n")
        key = path, "main", 0x401000
        with (
            patch(
                "rebrew.source.rewrite_gate._measure",
                side_effect=[
                    {key: {"status": "EXACT", "object_evidence": {"sha256": "before"}}},
                    {key: {"status": "EXACT", "object_evidence": {"sha256": "after"}}},
                ],
            ),
            pytest.raises(ValueError, match="native verification changed"),
        ):
            apply_verified_rewrite(
                tmp_path,
                tmp_path,
                {path: (original, candidate), header: (None, b"typedef int Record;\n")},
                [path],
            )
        assert path.read_bytes() == original
        assert not header.exists()
        assert not list(tmp_path.glob(".rebrew-stage-*"))

    def test_review_and_apply_keeps_live_casts_in_other_editions(self, tmp_path: Path) -> None:
        path = tmp_path / "src" / "unit.c"
        path.parent.mkdir()
        original = (
            "#ifdef SECOND\n"
            "typedef short WORD;\n"
            "#else\n"
            "typedef int WORD;\n"
            "#endif\n"
            "int f(WORD x, int y, int *ptr, WORD *other) {\n"
            "    int a = (int)y;\n"
            "    int b = ((WORD)y) + x;\n"
            "    short z = (short)y;\n"
            "    int c = *(int *)(ptr + 2);\n"
            "    int d = *(int *)(other + 2);\n"
            "    return a + b + z + c + d;\n"
            "}\n"
        )
        path.write_text(original)
        (tmp_path / "rebrew-project.toml").write_text("[targets.first]\n[targets.second]\n")
        first = ProjectConfig(
            root=tmp_path, reversed_dir=path.parent, target_name="first", module="FIRST"
        )
        second = ProjectConfig(
            root=tmp_path,
            reversed_dir=path.parent,
            target_name="second",
            module="SECOND",
            defines=["SECOND"],
        )
        with (
            patch("rebrew.source.dead_casts.require_config", return_value=first),
            patch("rebrew.source.dead_casts.load_config", side_effect=[first, second] * 4),
        ):
            args = ["source", "drop-dead-casts", str(path), "--json"]
            checked = CliRunner().invoke(app, [*args, "--check"])
            assert checked.exit_code == 1 and checked.stdout, (checked.output, checked.exception)
            report = cli_payload(checked)
            assert path.read_text() == original
            assert report["total"] == 3
            assert "+    int c = ptr[2];" in report["diff"]
            rejected = CliRunner().invoke(app, [*args, "--expected-digest", "old"])
            assert rejected.exit_code == 2, rejected.output
            assert path.read_text() == original
            applied = CliRunner().invoke(app, [*args, "--expected-digest", report["input_digest"]])
            assert applied.exit_code == 0, applied.output
            repeated = CliRunner().invoke(app, [*args, "--check"])
            assert repeated.exit_code == 0 and cli_payload(repeated)["diff"] == ""
        assert "(WORD)y" in path.read_text()
        assert "(int)y" not in path.read_text()
        assert "(short)y" not in path.read_text()
        assert "ptr[2]" in path.read_text()
        assert "*(int *)(other + 2)" in path.read_text()
