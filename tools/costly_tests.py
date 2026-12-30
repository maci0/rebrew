"""Write ``tests/costly_tests.txt``, the tests ``pytest --everyday`` leaves out.

Reads the records of ``pytest --record-cost FILE`` and lists the test functions with the highest CPU time per
case until the others fit ``--budget``. A shared fixture is charged to the test that ran first, so a second
record, made with ``--everyday``, shows what the first list only moved: pass both files, and each case counts at
its highest cost.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

_LIST = Path(__file__).resolve().parents[1] / "tests" / "costly_tests.txt"
_HEADER = """\
# Test functions `make test` leaves out: the highest CPU time per case.
# `make test-all`, `make pr-check`, the pre-push hook and CI run them.
# Written by tools/costly_tests.py; tests/everyday.py has the commands.
"""


def costly(records: list[Path], budget: float) -> list[str]:
    """The functions to leave out so that the other cases' CPU seconds sum to at most *budget*."""
    cases: dict[str, float] = {}
    for path in records:
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            cases[row["id"]] = max(float(row["cpu"]), cases.get(row["id"], 0.0))
    functions: dict[str, list[float]] = {}
    for nodeid, cpu in cases.items():
        functions.setdefault(nodeid.partition("[")[0], []).append(cpu)
    left = math.fsum(cases.values())
    listed: list[str] = []
    for name, costs in sorted(functions.items(), key=lambda row: (-sum(row[1]) / len(row[1]), row)):
        if left <= budget:
            break
        left -= math.fsum(costs)
        listed.append(name)
    return sorted(listed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("records", nargs="+", type=Path, metavar="FILE")
    parser.add_argument("--budget", type=float, required=True, help="CPU seconds the rest may use")
    args = parser.parse_args()
    names = costly(args.records, args.budget)
    _LIST.write_text(_HEADER + "".join(f"{name}\n" for name in names), encoding="utf-8")
    print(f"{_LIST.name}: {len(names)} test functions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
