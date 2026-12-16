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

    @pytest.mark.parametrize("study", ["PERFORMANCE_SCALING", "PERFORMANCE_FOLLOWUP"])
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
        assert page.count("<section ") == len(cases)
        assert page.count("100,000,000,000</th>") == len(cases)
        assert page.count("<h4>Change</h4>") == len(cases)
        assert page.count("M · ") == len(record["results"])
        assert "<script" not in page and "https://" not in page
