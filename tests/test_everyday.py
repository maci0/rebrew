"""``pytest --everyday``, its list of costly tests, and the tool that writes the list."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from collect_inventory import inventory
from everyday import costly_tests, function_id
lazy import pytest

from tools.costly_tests import costly

ROOT = Path(__file__).resolve().parents[1]


def _record(path: Path, cpu: dict[str, float]) -> Path:
    path.write_text(
        "".join(json.dumps({"id": nodeid, "cpu": cost}) + "\n" for nodeid, cost in cpu.items()),
        encoding="utf-8",
    )
    return path


class TestCostlyList:
    def test_every_listed_test_is_collected(self, request: pytest.FixtureRequest) -> None:
        """A renamed test would otherwise join the everyday run unseen."""
        listed = costly_tests()
        assert listed
        gone = listed - {function_id(nodeid) for nodeid in inventory(request).nodeids}
        assert not gone, f"tests/costly_tests.txt names no collected test: {sorted(gone)}"

    def test_the_costliest_cases_go_first_and_the_rest_fits_the_budget(
        self, tmp_path: Path
    ) -> None:
        record = _record(
            tmp_path / "a", {"t::slow": 5.0, "t::many[a]": 1.0, "t::many[b]": 1.5, "t::mid": 2.0}
        )
        assert costly([record], 10.0) == []
        assert costly([record], 4.5) == ["t::slow"]
        assert costly([record], 2.5) == ["t::mid", "t::slow"]

    def test_a_cost_the_first_list_moved_counts(self, tmp_path: Path) -> None:
        full = _record(tmp_path / "a", {"t::first": 4.0, "t::second": 0.1})
        moved = _record(tmp_path / "b", {"t::second": 4.0})
        assert costly([full], 1.0) == ["t::first"]
        assert costly([full, moved], 1.0) == ["t::first", "t::second"]


def test_everyday_leaves_out_listed_tests_and_records_the_others(tmp_path: Path) -> None:
    (tmp_path / "test_x.py").write_text(
        "import pytest\n"
        "@pytest.mark.parametrize('n', [1, 2])\n"
        "def test_costly(n): pass\n"
        "def test_cheap(): pass\n",
        encoding="utf-8",
    )
    (tmp_path / "costly_tests.txt").write_text("# why\ntest_x.py::test_costly\n", encoding="utf-8")
    (tmp_path / "conftest.py").write_text(
        "import everyday\nfrom pathlib import Path\n"
        "everyday.costly_tests.__defaults__ = (Path(__file__).with_name('costly_tests.txt'),)\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "everyday", "--everyday", "--record-cost=cost"]
        + ["-p", "no:cacheprovider", "--rootdir=.", "-c", "/dev/null", "."],
        cwd=tmp_path,
        env={"PYTHONPATH": f"{ROOT / 'tests'}:{ROOT / 'src'}:{ROOT}", "PATH": ""},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1 passed, 2 deselected" in result.stdout
    assert "SKIPPED-costly-tests" in result.stdout
    (line,) = (tmp_path / "cost").read_text(encoding="utf-8").splitlines()
    row = json.loads(line)
    assert row["id"] == "test_x.py::test_cheap"
    assert row["cpu"] >= 0
