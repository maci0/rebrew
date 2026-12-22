"""Cover the instruction-count tools without the ``perf`` binary."""

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from html_validate import assert_valid

from tools import instruction_scaling, instruction_sweep, plot_instructions
from tools.instruction_profile import fold, python_frame, rank

_ROOT = Path(__file__).resolve().parents[1]


def _sample(instructions: int) -> dict[str, Any]:
    return {
        "instructions": instructions,
        "exit": 0,
        "peak_rss_kib": 2048,
        "wall_seconds": 0.5,
        "stdout_sha256": "00",
        "stderr_tail": "<private>",
    }


class TestSweep:
    def test_invocations_are_unique_and_skip_help(self, tmp_path: Path) -> None:
        table = tmp_path / "commands.tsv"
        lines = ["rebrew lint", "rebrew lint", "rebrew lint --help", "rebrew todo"]
        table.write_text("invocation\n" + "\n".join(lines) + "\n", encoding="utf-8")
        assert instruction_sweep.read_invocations(table, ".") == ["rebrew lint", "rebrew todo"]
        assert instruction_sweep.read_invocations(table, "todo") == ["rebrew todo"]

    def test_median_and_range(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        counts = iter([900, 30, 10, 20])
        monkeypatch.setattr(instruction_sweep, "run_once", lambda *_: _sample(next(counts)))
        result = instruction_sweep.measure(tmp_path, tmp_path, "x", warmups=1, runs=3, timeout=1)
        assert [result[f"instructions{key}"] for key in ("", "_min", "_max")] == [20, 10, 30]

    def test_one_failed_run_is_the_result(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        samples = iter([{"timeout": 1}, _sample(5)])
        monkeypatch.setattr(instruction_sweep, "run_once", lambda *_: next(samples))
        result = instruction_sweep.measure(tmp_path, tmp_path, "x", warmups=0, runs=2, timeout=1)
        assert result == {"timeout": 1}

    def test_timeout_is_not_a_measurement(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(instruction_sweep, "run_once", lambda *_: {"timeout": 1})
        result = instruction_sweep.measure(tmp_path, tmp_path, "x", warmups=1, runs=1, timeout=1)
        assert result == {"timeout": 1}


class TestProfile:
    def test_fold_and_rank(self) -> None:
        text = [
            "\t7f01 native_leaf+0x10 (/usr/lib/libc.so)\n",
            "\t7f02 py::inner:/x/src/rebrew/a.py+0x5 (/tmp/perf-1.map)\n",
            "\t7f03 py::outer:/x/src/rebrew/a.py+0x5 (/tmp/perf-1.map)\n",
            "\n",
        ]
        stacks = fold(text * 2)
        total, own, inclusive, _ = rank(stacks)
        assert total == 2
        assert own == Counter({"rebrew/a.py:inner": 2})
        assert inclusive == Counter({"rebrew/a.py:inner": 2, "rebrew/a.py:outer": 2})
        assert python_frame("native_leaf") is None


class TestScalingProject:
    def test_commands_read_the_generated_project(self, tmp_path: Path) -> None:
        instruction_scaling.make_project(tmp_path / "p", 10)
        result = subprocess.run(
            [sys.executable, "-m", "rebrew", "status", "--json"],
            cwd=tmp_path / "p",
            capture_output=True,
            timeout=120,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert b"STUB" in result.stdout


class TestProjection:
    def test_linear_growth_projects_one_decade(self) -> None:
        points, note = plot_instructions.project({n: 500 + 7 * n for n in (1, 10, 100, 1000)})
        assert points == {10_000: 70_500}
        assert "held-out" in note

    @pytest.mark.parametrize(
        "points", [{1: 5, 10: 50, 100: 500}, {n: 500 + n * n for n in (1, 10, 100, 1000)}]
    )
    def test_unvalidated_growth_projects_nothing(self, points: dict[int, int]) -> None:
        assert plot_instructions.project(points)[0] == {}


class TestReport:
    def test_a_study_of_timeouts_renders(self) -> None:
        slow = {"timeout": 1}
        rows = [{"command": "rebrew x", "side": s, "n": 1, **slow} for s in ("base", "new")]
        page = plot_instructions.render(
            {
                "host": "h",
                "base": "a",
                "new": "b",
                "metric": "m",
                "sweep": {"rebrew x": {"base": slow, "new": slow}},
                "scaling": {"unit": "functions", "results": rows},
                "profiles": {},
            }
        )
        assert "0 commands" in page
        assert "N/A (over 1 s)" in page

    def test_rare_stacks_merge_the_same_way_on_both_sides(self, tmp_path: Path) -> None:
        deep = ";".join(f"py::f{i}:/x/src/rebrew/a.py" for i in range(20))
        paths = [tmp_path / "base", tmp_path / "new"]
        paths[0].write_text(f"{deep} 1\nlibc 9999\n", encoding="utf-8")
        paths[1].write_text(f"{deep} 1\nlibc 9\n", encoding="utf-8")
        base, new = plot_instructions.fold_python(paths, 10)
        assert base == {"native": 99_990, ";".join(f"rebrew/a.py:f{i}" for i in range(20)): 10}
        assert base.keys() == new.keys()

    def test_collected_record_renders_offline(self, tmp_path: Path) -> None:
        sides = {"base": _sample(4_000), "new": _sample(1_000)}
        sweep = {"metric": "instructions:u", "results": {"rebrew <lint>": sides}}
        rows = [
            {"command": "rebrew <lint>", "side": side, "n": n, **_sample(scale * (900 + n))}
            for side, scale in (("base", 4), ("new", 1))
            for n in (1, 10, 100, 1000)
        ]
        rows += [{"command": "rebrew slow", "side": s, "n": 1, **_sample(5)} for s in sides]
        rows.append({"command": "rebrew slow", "side": "base", "n": 10, "timeout": 60})
        scaling = {"host": "<host>", "unit": "functions", "results": rows}
        for name, record in (("sweep", sweep), ("scaling", scaling)):
            (tmp_path / name).write_text(json.dumps(record), encoding="utf-8")
        (tmp_path / "folded").write_text("py::main:/x/src/rebrew/a.py 3\n", encoding="utf-8")
        record, page = tmp_path / "record.json", tmp_path / "page.html"
        command = [sys.executable, str(_ROOT / "tools/plot_instructions.py"), record, page]
        command += ["--collect", tmp_path / "sweep", tmp_path / "scaling"]
        command += ["--revisions", "aaa", "bbb"]
        command += ["--profile", "rebrew <lint>", tmp_path / "folded", tmp_path / "folded"]
        subprocess.run([str(part) for part in command], timeout=60, check=True)
        assert "private" not in record.read_text(encoding="utf-8")
        html = page.read_text(encoding="utf-8")
        assert html.count("<tr><th>100,000,000,000</th>") == 2
        assert "P 10,900" in html
        assert "N/A (over 60 s)" in html
        assert "30,000,000 instructions" in html
        assert "<script" not in html
        assert "https://" not in html
        assert "rebrew <lint>" not in html
        assert_valid([page])  # skips without Biome, so it comes last
