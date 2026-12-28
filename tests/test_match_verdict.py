"""A search score is no status: only a comparison with the binary prints EXACT or RELOC."""

from __future__ import annotations

import json
from io import StringIO
from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest
import typer
from rich.console import Console
from rich.theme import Theme

from rebrew.compiler.compile import CompareResult
from rebrew.matching import run, sweep
from rebrew.matching.batch import StubInfo
from rebrew.matching.ga import TOO_SMALL_SCORE
from rebrew.status_style import STATUS_COLORS
from rebrew.theme import RICH_STYLES

BODY = b"\x55\x8b\xec\x5d\xc3"


@pytest.fixture
def screen(monkeypatch: pytest.MonkeyPatch) -> StringIO:
    """The color output of both modules."""
    buffer = StringIO()
    console = Console(
        file=buffer,
        width=110,
        height=60,
        force_terminal=True,
        color_system="truecolor",
        no_color=False,
        theme=Theme(RICH_STYLES),
    )
    monkeypatch.setattr(run, "console", console)
    monkeypatch.setattr(sweep, "console", console)
    return buffer


def _color(status: str) -> str:
    """The escape sequence of a status color."""
    value = STATUS_COLORS[status].split("#")[1]
    return "38;2;" + ";".join(str(int(value[i : i + 2], 16)) for i in (0, 2, 4))


def _plain(buffer: StringIO) -> str:
    from rich.text import Text

    return Text.from_ansi(buffer.getvalue()).plain


def _params(tmp_path: Path, arch: str = "x86_32") -> Any:
    cfg = SimpleNamespace(root=tmp_path, arch=arch, compiler_profile="msvc-6.0", compile_timeout=60)
    return SimpleNamespace(
        cfg=cfg,
        seed_c=tmp_path / "seed.c",
        seed_src="int f(void){return 1;}",
        cl="cl",
        inc="",
        cflags="/O1",
        symbol="_f",
        target_bytes=BODY,
        va_int=0x401000,
        target_size=5,
        msvc_env={},
        cc=None,
    )


def _single_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, score: float, arch: str = "x86_32"
) -> None:
    class Search:
        rng_seed, pairs_count, generation = 7, 0, 1

        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def run(self, **kwargs: object) -> tuple[str, float]:
            return "int f(void){return 2;}", score

        def close(self) -> None:
            pass

    monkeypatch.setattr(run, "BinaryMatchingGA", Search)
    monkeypatch.setattr(run, "_save_solution", lambda *a, **k: None)
    monkeypatch.setattr(run, "read_source_bindings", lambda *a, **k: [])
    run.run_single_ga(
        _params(tmp_path, arch),
        out_dir="out",
        pop_size=4,
        generations=1,
        jobs=1,
        compare_obj=False,
        lib=None,
        ldflags=None,
        seed=7,
        json_output=False,
        extra_seed=None,
        no_seed=True,
        kuna_seed=False,
    )


def test_a_run_names_its_best_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, screen: StringIO
) -> None:
    _single_run(tmp_path, monkeypatch, 0.0)
    text = _plain(screen)
    assert "Best candidate: out/best.c, score 0.00 (lower is better)" in text
    assert "whose addresses the score does not" in text and "'rebrew test'" in text
    assert "EXACT" not in text and _color("EXACT") not in screen.getvalue()


@pytest.mark.parametrize(
    ("score", "said"),
    [
        (3500.0, "Best candidate: out/best.c, score 3,500.00 (lower is better)"),
        (TOO_SMALL_SCORE, "Best candidate: none, no candidate has half of the target's size"),
    ],
)
def test_a_run_without_a_match(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    screen: StringIO,
    score: float,
    said: str,
) -> None:
    with pytest.raises(typer.Exit) as stopped:
        _single_run(tmp_path, monkeypatch, score)
    assert stopped.value.exit_code == 1
    assert said in _plain(screen)


@pytest.mark.parametrize("arch", ["x86_32", "x86_64"])
def test_prove_is_advised_where_it_can_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, screen: StringIO, arch: str
) -> None:
    with pytest.raises(typer.Exit):
        _single_run(tmp_path, monkeypatch, 3500.0, arch)
    text = "".join(_plain(screen).split())
    assert ("rebrewprove" in text) is (arch == "x86_32")
    assert (f"rebrewdiff{tmp_path}/seed.c" in text) is (arch == "x86_64")


def test_the_history_scores_only_scored_candidates(tmp_path: Path, screen: StringIO) -> None:
    rows = [
        {"symbol": "_a", "matched": True, "score": -100.0},
        {"symbol": "_b", "matched": False, "score": 5000.0},
        {"symbol": "_c", "matched": False, "score": TOO_SMALL_SCORE},
    ]
    log = tmp_path / ".rebrew" / "ga_runs.jsonl"
    log.parent.mkdir()
    log.write_text(
        "".join(
            json.dumps({"ts": "2026-08-07T10:00:00+00:00", "target": "T", "va": "0x1", **row})
            + "\n"
            for row in rows
        ),
        encoding="utf-8",
    )
    run.show_ga_history(SimpleNamespace(root=tmp_path), False, target="T")
    text = _plain(screen)
    assert "Score (lower is better): average 2,450.00, best -100.00" in text
    assert "_c  no candidate has half of the target's size" in text
    assert "0 = exact" not in text and _color("EXACT") not in screen.getvalue()
    assert "\x1b[32m" not in screen.getvalue()


def test_a_flag_sweep_names_its_best_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, screen: StringIO
) -> None:
    monkeypatch.setattr(sweep, "_run_flag_sweep_for", lambda *a, **k: [(0.0, "/O1"), (42.0, "")])
    monkeypatch.setattr(sweep, "_build_candidate", lambda *a, **k: SimpleNamespace(ok=False))
    sweep.run_single_flag_sweep(_params(tmp_path), tier="quick", jobs=1, json_output=False)
    text = _plain(screen)
    assert "Score (lower is better)  Flags" in text
    assert "Best candidate with /O1. 'rebrew test' gives its status." in text
    assert "EXACT" not in text


@pytest.mark.parametrize(("relocs", "status"), [([], "EXACT"), ([1], "RELOC")])
def test_a_toolchain_sweep_prints_the_status_of_its_comparison(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    screen: StringIO,
    relocs: list[int],
    status: str,
) -> None:
    monkeypatch.setattr(sweep, "_vendored_msvc_toolchains", lambda *a, **k: [("good", "", "")])
    monkeypatch.setattr(sweep, "_installed_toolchains", lambda cfg, tcs: (tcs, []))
    monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {})
    monkeypatch.setattr(sweep, "build_iat_region", lambda cfg: None)
    monkeypatch.setattr(
        sweep,
        "_build_candidate",
        lambda *a, **k: SimpleNamespace(
            ok=True, obj_bytes=BODY, reloc_offsets=relocs, typed_relocs=None
        ),
    )
    monkeypatch.setattr(sweep, "score_candidate", lambda *a, **k: SimpleNamespace(total=0.0))
    monkeypatch.setattr(sweep, "smart_reloc_compare", lambda *a, **k: (True, 5, 5, relocs, []))
    sweep.run_single_toolchain_sweep(_params(tmp_path), json_output=False)
    other = "RELOC" if status == "EXACT" else "EXACT"
    assert status in _plain(screen) and _color(status) in screen.getvalue()
    assert other not in _plain(screen) and _color(other) not in screen.getvalue()
    assert "good matches. Set it as the profile of the project" in _plain(screen)


def test_a_toolchain_and_flag_sweep_has_no_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, screen: StringIO
) -> None:
    monkeypatch.setattr(sweep, "_vendored_msvc_toolchains", lambda *a, **k: [("good", "", "")])
    monkeypatch.setattr(sweep, "_installed_toolchains", lambda cfg, tcs: (tcs, []))
    monkeypatch.setattr(sweep, "_run_flag_sweep_for", lambda *a, **k: [(0.0, "/O1")])
    sweep.run_single_toolchain_flag_sweep(
        _params(tmp_path), tier="quick", jobs=1, json_output=False
    )
    text = " ".join(_plain(screen).split())
    assert "Best candidate: good with /O1. Set TOOLCHAIN and CFLAGS of the function" in text
    assert "EXACT" not in text and _color("EXACT") not in screen.getvalue()


@pytest.mark.parametrize(
    ("fix_cflags", "verdict", "said", "total"),
    [
        (
            False,
            "",
            "Best candidate with /O1. --fix-cflags compares it with the binary",
            "Of 1 function: 1 with a candidate to compare, 1 compiled",
        ),
        (
            True,
            "RELOC",
            "RELOC with /O1, CFLAGS updated",
            "Of 1 function: 1 matched, 1 compiled",
        ),
        (
            True,
            "NEAR_MATCHING",
            "The comparison says NEAR_MATCHING, nothing recorded: wrong callee",
            "Of 1 function: 0 matched, 1 compiled",
        ),
    ],
)
def test_a_batch_sweep_takes_the_status_from_the_comparison(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    screen: StringIO,
    fix_cflags: bool,
    verdict: str,
    said: str,
    total: str,
) -> None:
    stub = StubInfo(
        filepath=tmp_path / "near.c",
        va="0x10001000",
        size=5,
        symbol="near",
        cflags="/O2",
        status="NEAR_MATCHING",
        module="T",
    )
    result = CompareResult(
        matched=verdict != "NEAR_MATCHING",
        status=verdict or "EXACT",
        match_percent=0.0,
        delta=0,
        obj_bytes=BODY,
        reloc_offsets=[],
        message=f"{verdict}: wrong callee",
    )
    inputs = "rebrew.verify.hash.comparison_inputs"
    monkeypatch.setattr(run, "run_flag_sweep", lambda *a, **k: (0.0, "/O1", [(0.0, "/O1")]))
    monkeypatch.setattr(inputs, lambda *a, **k: {})
    monkeypatch.setattr(f"{inputs}_current", lambda *a, **k: True)
    monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", lambda *a, **k: result)
    monkeypatch.setattr(
        "rebrew.compiler.overrides.resolve_compile_overrides", lambda *a, **k: ("msvc-6.0", "/O2")
    )
    monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: BODY)
    monkeypatch.setattr("rebrew.metadata.functions.update_source_status", lambda *a, **k: True)
    monkeypatch.setattr("rebrew.matcher.save_solutions", lambda *a, **k: None)
    monkeypatch.setattr(run, "update_cflags_annotation", lambda *a, **k: True)
    monkeypatch.setattr(run, "_patch_verify_cache_best_effort", lambda *a, **k: None)
    cfg = SimpleNamespace(
        root=tmp_path,
        reversed_dir=tmp_path,
        metadata_dir=tmp_path,
        target_binary=tmp_path / "x",
        target_name="T",
    )
    run._run_batch_flag_sweep(
        [stub], cfg, "quick", 1, fix_cflags, False, "sweep", name_to_va={"near": 0x10001000}
    )
    text = " ".join(_plain(screen).split())
    assert "Score (lower is better) Flags 0.00 /O1" in text
    assert said in text and total in text
    assert _color("EXACT") not in screen.getvalue()
    assert (_color("RELOC") in screen.getvalue()) is (verdict == "RELOC")


@pytest.mark.parametrize(
    ("statuses", "headings", "total"),
    [
        (["NOT_RUN"] * 3, ["Not compared"], "3 functions not run"),
        (
            ["EXACT", "STUB", "SIZE_MISMATCH", "COMPILE_ERROR"],
            ["Not matched", "Not compared"],
            "1 of 4 functions matched, 2 unmatched, 1 not compared",
        ),
        (["RELOC", "NEAR_MATCHING"], ["Not matched"], "1 of 2 functions matched, 1 unmatched"),
        (["COMPILE_ERROR"], ["Not compared"], "0 of 1 function matched, 1 not compared"),
    ],
)
def test_verify_counts_what_it_did_not_compare(
    monkeypatch: pytest.MonkeyPatch, statuses: list[str], headings: list[str], total: str
) -> None:
    from rebrew.metadata.bindings import SourceBinding
    from rebrew.verify import cli

    buffer = StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buffer, width=100, height=60))
    matches = ("EXACT", "RELOC")
    rows = [
        {"va": f"0x{va:08x}", "name": f"f_{va:x}", "status": status, "passed": status in matches}
        for va, status in enumerate(statuses, 0x401000)
    ]
    failures = [
        (SourceBinding(va=int(row["va"], 16), name=row["name"]), "the reason")
        for row in rows
        if not row["passed"]
    ]
    passed = len(rows) - len(failures)
    cli._print_results(rows, failures, None, None, False, False, len(rows), passed, len(failures))
    lines = buffer.getvalue().splitlines()
    assert [line for line in lines if line.startswith("Not ")] == headings
    assert lines[-1] == total and "failed" not in buffer.getvalue()
