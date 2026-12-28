"""tests/test_onboarding.py — scripted first-run onboarding on a real fixture.

Runs the REAL `rebrew intake` journey (init + toolchain + functions + document)
on the checked-in ``tests/fixtures/mini_pe.exe`` and asserts the onboarding
contract: a fresh project with a populated function list, documented skeletons
with valid rebrew markers, a healthy ``rebrew doctor`` report (all
toolchain-INDEPENDENT checks non-fail — compiler/toolchain checks depend on
docker images / native compilers and are excluded), and a concrete next-steps
summary.  Rizin's subprocess is stubbed for determinism (its output is
environment-dependent); everything else — binary, detection, scaffold,
doctor — is real.

Also asserts that `rebrew init`'s "Next steps" points at docs/GETTING_STARTED.md.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

import rebrew.app.main as main_mod

FIXTURE = Path(__file__).parent / "fixtures" / "mini_pe.exe"

# The real rizin output for the fixture (recorded once; stubbed for
# determinism so the test passes on machines without rizin).
FAKE_FUNCS: list[tuple[int, int, str]] = [
    (0x00401000, 11, "entry0"),
    (0x00401018, 2, "fcn.00401018"),
]

# Doctor checks that must never fail on a fresh intake regardless of the
# machine's docker images / native compilers.
_TOOLCHAIN_INDEPENDENT = {
    "rebrew-project.toml",
    "Target binary",
    "Arch / Format",
    "Function list",
    "SourceBinding staleness",
    "Source files",
    "Bin directory",
    "Metadata TOML",
}

_MARKER_RE = re.compile(r"// (FUNCTION|STUB|LIBRARY): [A-Za-z0-9_]+ 0x[0-9a-fA-F]+")


class TestOnboardingJourney:
    def _patch_env(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> CliRunner:
        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.intake._enumerate_functions", lambda b: FAKE_FUNCS)
        return runner

    def test_intake_produces_documented_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runner = self._patch_env(monkeypatch, tmp_path)
        result = runner.invoke(main_mod.app, ["intake", str(FIXTURE), "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["target"] == "mini_pe"
        assert data["functions"] == 2
        assert data["documented"] == 2
        assert "doctor" in data["next"]

        # function_structure.json populated from the binary.
        import json as _json

        rows = _json.loads(
            (tmp_path / "src" / "mini_pe" / "function_structure.json").read_text(encoding="utf-8")
        )
        vas = {r["va"] for r in rows}
        assert 0x00401000 in vas
        assert 0x00401018 in vas

        # Pure-C skeletons resolve their identities from the managed store.
        from rebrew.config import load_config
        from rebrew.metadata.bindings import read_source_bindings

        cfg = load_config(tmp_path)
        skeletons = sorted((tmp_path / "src" / "mini_pe").glob("*.c"))
        assert len(skeletons) == 2
        assert all(
            not _MARKER_RE.match(line.strip())
            for f in skeletons
            for line in f.read_text(encoding="utf-8").splitlines()
        )
        identities = [
            ann for f in skeletons for ann in read_source_bindings(f, metadata_dir=cfg.metadata_dir)
        ]
        assert {ann.va for ann in identities} == vas
        assert all(ann.kind == "STUB" and ann.symbol for ann in identities)

        # Binary copied into original/.
        assert (tmp_path / "original" / "mini_pe.exe").exists()

    def test_doctor_clean_on_fresh_intake(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runner = self._patch_env(monkeypatch, tmp_path)
        intake = runner.invoke(main_mod.app, ["intake", str(FIXTURE), "--json"])
        assert intake.exit_code == 0, intake.output

        doctor = runner.invoke(main_mod.app, ["doctor", "--json"])
        report = cli_payload(doctor)
        fails = [c for c in report["checks"] if c["status"] == "fail"]
        # No toolchain-independent check may fail on a fresh intake.  The
        # Toolchain check legitimately fails where the rebrew images are not
        # built (a CI runner has none), so doctor's exit code is not asserted.
        assert all(c["name"] not in _TOOLCHAIN_INDEPENDENT for c in fails), fails

    def test_intake_terminal_output_lists_next_steps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runner = self._patch_env(monkeypatch, tmp_path)
        result = runner.invoke(main_mod.app, ["intake", str(FIXTURE)])
        assert result.exit_code == 0, result.output
        combined = result.stdout + result.stderr
        assert "Intake complete" in combined
        assert "Next: rebrew doctor" in combined
        assert "GETTING_STARTED.md" in combined
        assert "ONBOARDING.md" in combined

    def test_intake_prints_the_binary_version_hint_as_text(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The hint is a string out of the analysed binary: printed, never read as markup
        (D-engines10-1010)."""
        runner = self._patch_env(monkeypatch, tmp_path)
        hint = "[link=https://example.invalid]MSVC 6.0[/link]"
        monkeypatch.setattr(
            "rebrew.intake._suggest_profile", lambda _binary: ("msvc-6.0", "msvc", hint, [])
        )
        result = runner.invoke(main_mod.app, ["intake", str(FIXTURE)])
        assert result.exit_code == 0, result.output
        assert f"detected compiler: MSVC, {hint}" in result.stdout + result.stderr

    def test_intake_names_the_compiler_also_for_a_given_toolchain(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The JSON keeps "unknown": the profile did not come from a detection."""
        from rebrew.toolchain_detect import ToolchainInfo

        runner = self._patch_env(monkeypatch, tmp_path)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.detect_toolchain",
            lambda _binary: ToolchainInfo(family="msvc", confidence="high", version_hint="6.0"),
        )
        command = ["intake", str(FIXTURE), "--toolchain", "msvc-6.0"]
        result = runner.invoke(main_mod.app, command)
        assert result.exit_code == 0, result.output
        assert "detected compiler: MSVC 6.0" in result.stdout + result.stderr
        again = runner.invoke(main_mod.app, [*command, "--json"])
        assert cli_payload(again)["family"] == "unknown"

    def test_intake_names_the_configured_container_runtime(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runner = self._patch_env(monkeypatch, tmp_path)
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "podman")
        result = runner.invoke(main_mod.app, ["intake", str(FIXTURE)])
        assert result.exit_code == 0, result.output
        combined = result.stdout + result.stderr
        if "runs through" not in combined:
            pytest.skip("the fixture's detected profile has no image")
        assert "runs through the podman image" in combined
        assert "docker image" not in combined

    def test_rerun_intake_is_idempotent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Re-running intake on an existing project must succeed (re-discovery)."""
        runner = self._patch_env(monkeypatch, tmp_path)
        first = runner.invoke(main_mod.app, ["intake", str(FIXTURE), "--json"])
        assert first.exit_code == 0, first.output
        second = runner.invoke(main_mod.app, ["intake", str(FIXTURE), "--json"])
        assert second.exit_code == 0, second.output
        data = cli_payload(second)
        assert data["functions"] == 2
        assert data["documented"] == 0


class TestInitOutput:
    def test_init_next_steps_link_onboarding_doc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runner = CliRunner()
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(main_mod.app, ["init", "--target", "demo", "--binary", "demo.exe"])
        assert result.exit_code == 0, result.output
        combined = result.stdout + result.stderr
        assert "Project created" in combined
        assert "GETTING_STARTED.md" in combined
        assert (tmp_path / "rebrew-project.toml").exists()
