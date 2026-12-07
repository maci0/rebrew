"""coverage_shards.py: the coverage gate, as parallel serial slipcover shards.

``make coverage`` runs this.  One slipcover process over the whole suite took
8 minutes in CI.  slipcover's pytest-xdist mode is faster but reported 85.2%
against 89.5% serially: workers miss lines.  Each shard here is a plain serial
slipcover run over a subset of the test files, so its counts are exact, and
``slipcover --merge`` unions the shards and applies the floor.

Files are assigned longest first to the least loaded shard.  The load is
the previous run's recorded per-test time for the file when the kept
``junit-*.xml`` beside this script's output cover it (a new or renamed file
takes the median recorded file time, so one unmeasured file neither piles
onto the shortest shard nor is treated as free), and byte size otherwise:
four shards balanced by size alone ran 99-159 s each, because size is a
poor proxy for run time.  The split decides which test files share a
process, so its default is fixed at the CI runner's count, not this host's
CPUs: a test that leaks state into a later file then fails here exactly as
it does in CI.

Each shard also writes ``junit-{index}.xml`` (per-test times) beside its
coverage JSON, kept even when a shard fails so a crashed or slow shard
still leaves its record; CI uploads them (see ``.github/workflows/ci.yml``)
rather than discarding the timings with the log.  Those records are read
before the stale ones are cleared, so one run's timings balance the next;
an unreadable record is named on stderr and ignored (the size fallback
covers it), never treated as a zero load.

Usage: coverage_shards.py --fail-under PERCENT [--shards N] [--out-dir DIR]
"""

# ruff: noqa: S314 -- the only XML read is this gate's own junit output.
from __future__ import annotations

import argparse
import statistics
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

#: Shards when ``--shards`` is not given: the CPUs of CI's ``ubuntu-24.04``
#: runner, which runs ``make coverage`` with this default.
DEFAULT_SHARDS = 4


def _project_root() -> Path:
    for directory in Path(__file__).resolve().parents:
        if (directory / "pyproject.toml").is_file():
            return directory
    raise SystemExit("coverage_shards.py: no pyproject.toml above this file")


def partition(
    files: list[Path],
    count: int,
    weights: dict[Path, float] | None = None,
) -> list[list[Path]]:
    """*files* in at most *count* non-empty shards, balanced by *weights*.

    Longest first to the least loaded shard.  A file missing from
    *weights* (a new test's first measured run aside, every file the
    previous run covered has a recorded time) takes the median weight of
    the files that do have one; with no weights at all, byte size is the
    load, as before.
    """
    shards: list[list[Path]] = [[] for _ in range(min(count, len(files)))]
    if not shards:
        return shards
    fallback = statistics.median(weights.values()) if weights else None

    def load(path: Path) -> float:
        if weights is not None and path in weights:
            return weights[path]
        if fallback is not None:
            return fallback
        return float(path.stat().st_size)

    loads = [0.0] * len(shards)
    for path in sorted(files, key=lambda p: (-load(p), p.name)):
        lightest = loads.index(min(loads))
        shards[lightest].append(path)
        loads[lightest] += load(path)
    return [sorted(shard) for shard in shards]


def recorded_weights(root: Path, out_dir: Path) -> dict[Path, float]:
    """Per-file seconds summed from the previous run's ``junit-*.xml``.

    A record that cannot be read is named on stderr and contributes
    nothing: its files then fall back to the median recorded load, not
    zero.  Classnames are ``tests.test_<name>`` (the ``tests`` package on
    ``pythonpath``); a ``tests/test_<name>.py`` path form is accepted too.
    """
    weights: dict[Path, float] = {}
    for record in sorted(out_dir.glob("junit-*.xml")):
        try:
            tree = ET.parse(record)
        except (OSError, ET.ParseError) as error:
            print(f"coverage_shards.py: unreadable {record.name}: {error}", file=sys.stderr)
            continue
        for case in tree.iter("testcase"):
            classname = case.get("classname") or ""
            parts = classname.split(".")
            if parts and parts[0] == "tests" and len(parts) > 1:
                module = parts[1]
            elif "/" in classname:
                module = Path(classname).stem
            else:
                continue
            try:
                seconds = float(case.get("time") or 0)
            except ValueError:
                continue
            path = root / "tests" / f"{module}.py"
            weights[path] = weights.get(path, 0.0) + seconds
    return weights


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fail-under", type=float, required=True, help="line coverage floor")
    parser.add_argument("--shards", type=int, default=DEFAULT_SHARDS, help="parallel shards")
    parser.add_argument("--out-dir", type=Path, default=Path("build/coverage"))
    args = parser.parse_args()
    if args.shards < 1:
        parser.error("--shards must be at least 1")
    root = _project_root()
    out_dir = args.out_dir if args.out_dir.is_absolute() else root / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    # Read the previous run's timings before clearing them: they balance
    # this run, and the cleared names are rewritten below.
    weights = recorded_weights(root, out_dir)
    for stale in out_dir.glob("shard-*"):
        stale.unlink()
    for stale in out_dir.glob("junit-*.xml"):
        stale.unlink()
    files = sorted((root / "tests").glob("test_*.py"))
    shards = partition(files, args.shards, weights or None)
    if weights:
        covered = sum(1 for path in files if path in weights)
        print(f"coverage_shards.py: balancing by recorded times for {covered}/{len(files)} files")
    else:
        print("coverage_shards.py: balancing by file size (no recorded per-test times)")
    # A separate interpreter per shard: slipcover instruments the process it
    # starts, so in-process parallelism would not be measured.
    runs = []
    for index, files in enumerate(shards):
        log = (out_dir / f"shard-{index}.log").open("wb")
        command = [
            sys.executable, "-m", "slipcover", "--json",
            "--out", str(out_dir / f"shard-{index}.json"),
            "-m", "pytest", *map(str, files), "-q", "-rs", "--tb=short", "--durations=20", "-p", "no:xdist",
            f"--junitxml={out_dir / f'junit-{index}.xml'}",
        ]  # fmt: skip
        runs.append((index, log, subprocess.Popen(command, cwd=root, stdout=log, stderr=log)))
    failed = []
    for index, log, process in runs:
        if process.wait() != 0:
            failed.append(index)
        log.close()
        sys.stdout.write(f"--- shard {index} ({len(shards[index])} files) ---\n")
        sys.stdout.write((out_dir / f"shard-{index}.log").read_text(errors="replace"))
    if failed:
        print(f"coverage_shards.py: shards {failed} failed", file=sys.stderr)
        return 1
    merge = [
        sys.executable, "-m", "slipcover", "--merge",
        *(str(out_dir / f"shard-{index}.json") for index in range(len(shards))),
        "--out", str(out_dir / "coverage.txt"), "--fail-under", str(args.fail_under),
    ]  # fmt: skip
    return subprocess.run(merge, cwd=root, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
