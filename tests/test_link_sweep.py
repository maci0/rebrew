"""Exit contract for a link sweep whose every candidate fails."""

from __future__ import annotations

import json
import tempfile
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from typer.testing import CliRunner


def test_windows_link_template_keeps_backslashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Windows-native ``link.txt`` template survives split+quote intact.

    POSIX ``shlex.split`` ate every backslash (``/out:C:scratchout.dll``)
    and a POSIX-quoted scratch path re-split wrong under the MSVC split;
    the sweep now MSVC-quotes ``{out}`` and parses with
    ``safe_shlex_split``. Captured argv must keep template paths verbatim.
    """
    from rebrew.buildsys import link_sweep
    from rebrew.utils import safe_shlex_split

    binary = tmp_path / "reference.exe"
    binary.write_bytes(b"reference")
    scratch = tmp_path / "scratch dir"
    scratch.mkdir()
    seen: list[list[str]] = []
    monkeypatch.setattr(
        link_sweep,
        "require_config",
        lambda *_args, **_kwargs: SimpleNamespace(target_binary=binary),
    )
    monkeypatch.setattr(link_sweep, "parse_pe", lambda _data: (None, None, None, None))
    monkeypatch.setattr(link_sweep, "_read_fields", lambda _path: {"Machine": 0x14C})
    monkeypatch.setattr(
        link_sweep,
        "_candidates",
        lambda _pe: [SimpleNamespace(name="base", options=[])],
    )
    monkeypatch.setattr(tempfile, "mkdtemp", lambda **_kwargs: str(scratch))

    def _capture(argv: list[str], **_kwargs: object) -> SimpleNamespace:
        seen.append(list(argv))
        return SimpleNamespace(stderr="link-studio", returncode=1)

    monkeypatch.setattr(link_sweep, "run_process_group", _capture)
    template = r"LINK.exe /out:{out} objs\a.obj {options}"
    result = CliRunner().invoke(link_sweep.app, ["--link-cmd", template])
    # All-failed still exits 2; the argv is the evidence.
    assert result.exit_code == 2, result.output
    assert seen, "run_process_group captured no argv"
    assert seen[0][2] == r"objs\a.obj"
    assert seen[0][1].endswith("scratch dir/base.dll")
    assert safe_shlex_split(template.format(out="x", options=""))[2] == r"objs\a.obj"


@pytest.mark.parametrize("json_output", [False, True])
def test_all_failed_links_exit_two_after_reporting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, json_output: bool
) -> None:
    from rebrew.buildsys import link_sweep

    binary = tmp_path / "reference.exe"
    binary.write_bytes(b"reference")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(
        link_sweep,
        "require_config",
        lambda *_args, **_kwargs: SimpleNamespace(target_binary=binary),
    )
    monkeypatch.setattr(link_sweep, "parse_pe", lambda _data: (None, None, None, None))
    monkeypatch.setattr(link_sweep, "_read_fields", lambda _path: {"Machine": 0x14C})
    monkeypatch.setattr(
        link_sweep,
        "_candidates",
        lambda _pe: [SimpleNamespace(name="base", options=[])],
    )
    monkeypatch.setattr(tempfile, "mkdtemp", lambda **_kwargs: str(scratch))
    monkeypatch.setattr(
        link_sweep,
        "run_process_group",
        lambda *_args, **_kwargs: SimpleNamespace(stderr="link failed", returncode=1),
    )

    argv = ["--link-cmd", "link {out} {options}"]
    if json_output:
        argv.append("--json")
    result = CliRunner().invoke(link_sweep.app, argv)

    assert result.exit_code == 2, result.output
    if json_output:
        report = json.loads(result.stdout)
        assert report["results"][0]["link_failed"] is True
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == "failure"
        assert error["message"] == "no candidate linked"
    else:
        assert result.stdout == ""
        assert result.stderr.count("no candidate linked") == 1
        assert "error: no candidate linked, so no field is classified" in result.stderr
