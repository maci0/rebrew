"""Exercise scaling workers and offline chart generation on tiny inputs."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tools.bench_scaling import CASES, workload

_ROOT = Path(__file__).resolve().parents[1]


class TestScaling:
    @pytest.mark.parametrize("case", CASES)
    def test_workload(self, case: str, tmp_path: Path) -> None:
        run, validate = workload(case, 1, tmp_path)
        validate(run())

    @pytest.mark.parametrize("case", ["hot", "bss", "data", "early", "late"])
    def test_partial_last_block_or_interval(self, case: str, tmp_path: Path) -> None:
        run, validate = workload(case, 131073, tmp_path)
        validate(run())

    def test_worker(self) -> None:
        command = [sys.executable, str(_ROOT / "tools/bench_scaling.py"), "--worker", "grid", "1"]
        if sys.platform == "win32":
            # Windows has no RUSAGE_CHILDREN. The worker must refuse to save a rate.
            refusal = subprocess.run(command, capture_output=True, timeout=60, check=False)
            assert refusal.returncode == 2
            assert b"refusing to save or compare" in refusal.stderr
            return
        result = subprocess.check_output(command, timeout=60)
        row = json.loads(result)
        assert len(row["cpu_ns"]) == len(row["wall_ns"]) == 9
        assert row["peak_bytes"] >= row["live_bytes"] >= 0
        assert row["stacks_ns"] == {}

    @pytest.mark.parametrize(
        "study",
        [
            "PERFORMANCE_SCALING",
            "PERFORMANCE_FOLLOWUP",
            "PERFORMANCE_100B",
            "PERFORMANCE_CONTRACTS",
            "PERFORMANCE_CONTRACT_MEMORY",
            "PERFORMANCE_BOUNDS",
            "PERFORMANCE_SPARSE",
            "PERFORMANCE_INTERVALS",
            "PERFORMANCE_JSON",
        ],
    )
    def test_offline_report(self, tmp_path: Path, study: str) -> None:
        source = tmp_path / "study.json"
        output = tmp_path / "study.html"
        record = json.loads((_ROOT / "docs" / f"{study}.json").read_text(encoding="utf-8"))
        record["host"] = "<host>"
        source.write_text(json.dumps(record), encoding="utf-8")
        subprocess.run(
            [sys.executable, str(_ROOT / "tools/plot_scaling.py"), str(source), str(output)],
            timeout=30,
            check=True,
        )
        page = output.read_text(encoding="utf-8")
        cases = {r["case"] for r in record["results"]}
        assert "&lt;host&gt;" in page and "<host>" not in page
        for note in record.get("notes", {}).values():
            assert note in page
        if study == "PERFORMANCE_100B":
            assert 'text-anchor="end">0</text>' in page
        assert page.count("<section ") == len(cases)
        assert page.count("100,000,000,000</th>") == len(cases)
        assert page.count("<h4>Change</h4>") == len(cases)
        assert page.count("M · ") == len(record["results"])
        assert "<script" not in page and "https://" not in page

    def test_cli_observations(self, tmp_path: Path) -> None:
        import csv

        sources = [_ROOT / "docs" / f"PERFORMANCE_{s}.tsv" for s in ("ACTIONS", "FIXTURES")]
        counts = []
        for source in sources:
            with source.open(encoding="utf-8") as stream:
                records = list(csv.DictReader(stream, delimiter="\t"))
            assert len({row["route"] for row in records}) == len(records)
            counts.append(len(records))
        assert counts == [272, 55]
        page = tmp_path / "observations.html"
        subprocess.run(
            [sys.executable, str(_ROOT / "tools/plot_actions.py"), *sources, "--output", page],
            timeout=30,
            check=True,
        )
        rendered = page.read_text(encoding="utf-8")
        assert rendered.count("<details>") == sum(counts)
        assert rendered.count("<meter ") == 3 * sum(counts)
        assert "<script" not in rendered
