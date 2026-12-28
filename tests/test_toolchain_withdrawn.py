"""A withdrawn toolchain is listed with its reason, never offered, and never run."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.app.main import app
lazy from rebrew.compiler.toolchain import list_toolchains
lazy from rebrew.config import ProjectConfig

WITHDRAWN = "msvc-9.0-sp1"


def test_the_registry_withdraws_the_itanium_compiler() -> None:
    from rebrew.compiler.toolchain import TOOLCHAINS

    assert "Itanium" in TOOLCHAINS[WITHDRAWN].withdrawn
    assert not TOOLCHAINS["msvc-9.0"].withdrawn


def test_withdrawn_helpers_agree_with_the_registry() -> None:
    """``withdrawn_profiles``/``withdrawn_profile_reason`` read the same registry.

    No test named them: a helper returning ``frozenset()``/``None`` always
    would still pass every indirect check (suggest/init/doctor read the
    registry directly), while ``init``/``cfg`` paths using the helper
    silently offered the withdrawn compiler.
    """
    from rebrew.compiler.toolchain import TOOLCHAINS
    from rebrew.init_profiles import withdrawn_profile_reason
    from rebrew.toolchain_detect.tables import withdrawn_profiles

    expected = {name for name, spec in TOOLCHAINS.items() if spec.withdrawn}
    assert WITHDRAWN in expected
    assert withdrawn_profiles() == expected
    assert all(withdrawn_profile_reason(name) == TOOLCHAINS[name].withdrawn for name in expected)
    assert withdrawn_profile_reason(WITHDRAWN) == TOOLCHAINS[WITHDRAWN].withdrawn
    assert withdrawn_profile_reason("msvc-9.0") is None
    assert withdrawn_profile_reason("no-such-profile") is None


def test_resolve_pkg_hook_prefers_a_pkg_override() -> None:
    """A monkeypatched package attribute wins; otherwise the current value stands."""
    import sys
    import types

    from rebrew.toolchain_detect.tables import resolve_pkg_hook

    original = object()
    current = object()
    pkg = types.SimpleNamespace(_hook_override=original)
    saved = sys.modules.get("rebrew.toolchain_detect")
    sys.modules["rebrew.toolchain_detect"] = pkg  # ty: ignore[invalid-assignment]
    try:
        assert resolve_pkg_hook(current, original, "_hook_override") is current
        override = object()
        pkg._hook_override = override
        assert resolve_pkg_hook(current, original, "_hook_override") is override
        assert resolve_pkg_hook(current, original, "_absent_attr_xyz") is current
    finally:
        if saved is None:
            del sys.modules["rebrew.toolchain_detect"]
        else:
            sys.modules["rebrew.toolchain_detect"] = saved


def test_toolchain_list_shows_the_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: False)
    monkeypatch.setattr("rebrew.toolchain_cli.docker_available", lambda: False)
    result = CliRunner().invoke(app, ["toolchain", "list", "--json"])
    assert result.exit_code == 0, result.output
    rows = {row["name"]: row for row in cli_payload(result)["toolchains"]}
    assert "Itanium" in rows[WITHDRAWN]["withdrawn"]
    assert rows["msvc-9.0"]["withdrawn"] is None


def test_toolchain_table_is_sorted_and_keeps_its_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """The table printed every row below "Showing 5 of …"."""
    monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: False)
    monkeypatch.setattr("rebrew.toolchain_cli.docker_available", lambda: False)
    known = sorted(row["name"] for row in list_toolchains())

    def names(*options: str) -> list[str]:
        result = CliRunner().invoke(app, ["toolchain", "list", *options])
        assert result.exit_code == 0, result.output
        rows = result.output.split("Runtime", 1)[1].split("\n\n")[0].splitlines()
        return [name for row in rows for name in row.split()[:1] if name in known]

    assert names() == known
    assert names("--limit", "5") == known[:5]
    assert names("--limit", "2", "--offset", "3") == known[3:5]


@pytest.mark.parametrize("command", ["build", "pull", "vendor"])
def test_no_command_assembles_a_withdrawn_toolchain(command: str) -> None:
    result = CliRunner().invoke(app, ["toolchain", command, WITHDRAWN, "--json"])
    assert result.exit_code != 0
    assert "withdrawn" in result.output and "Itanium" in result.output


def test_init_does_not_offer_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["init", "--toolchain", WITHDRAWN, "--json"])
    assert result.exit_code != 0
    assert "withdrawn" in result.output and "Itanium" in result.output
    assert not (tmp_path / "rebrew-project.toml").exists()


def test_a_toolchain_sweep_leaves_it_out() -> None:
    from rebrew.matching.sweep import _vendored_msvc_toolchains

    names = [name for name, _cl, _inc in _vendored_msvc_toolchains(SimpleNamespace())]
    assert WITHDRAWN not in names and "msvc-9.0" in names
    assert _vendored_msvc_toolchains(SimpleNamespace(compiler_profile=WITHDRAWN), only="9.0") == [
        ("msvc-9.0", "", "")
    ]


def test_doctor_names_the_reason_not_a_build() -> None:
    from rebrew.doctor import check_toolchain_backed
    from rebrew.doctor.checks import FAIL

    result = check_toolchain_backed(
        cast("ProjectConfig", SimpleNamespace(compiler_profile=WITHDRAWN, root=Path(".")))
    )
    assert result.status == FAIL
    assert "Itanium" in result.message
    assert "build" not in result.fix and "vendor" not in result.fix


def test_a_project_naming_it_loads_and_its_compile_is_refused_unrun(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stored evidence names the profile, so the project loads; the compile says why it cannot run."""
    from rebrew.compiler.compile import compile_to_obj
    from rebrew.compiler.toolchain import COMPILER_WITHDRAWN, CompilerNotOffered
    from rebrew.config import load_config

    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "original/main.exe"\n'
        f'[compiler]\nprofile = "{WITHDRAWN}"\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
    cfg = load_config(tmp_path)
    assert cfg.compiler_profile == WITHDRAWN

    def ran(*args: Any, **kwargs: Any) -> None:
        pytest.fail("a withdrawn compiler was run")

    monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", ran)
    source = tmp_path / "f.c"
    source.write_text("int f(void) { return 0; }\n", encoding="utf-8")
    errors: list[Any] = []
    obj, message = compile_to_obj(cfg, source, "", tmp_path, backend_errors=errors)
    assert obj is None and "Itanium" in message
    assert isinstance(errors[0], CompilerNotOffered)
    assert errors[0].error_code == COMPILER_WITHDRAWN
    assert json.loads(json.dumps(errors[0].to_dict()))["error_code"] == COMPILER_WITHDRAWN
