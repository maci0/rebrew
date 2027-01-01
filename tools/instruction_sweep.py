"""Compare retired user instructions of ``rebrew`` commands between source trees.

Instruction counts do not depend on host load, so commands run in parallel and the
sweep is usable on a shared machine. Wall time is reported for context only.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
lazy import argparse
lazy import csv
lazy import hashlib
lazy import json
lazy import os
lazy import re
lazy import shlex
lazy import signal
lazy import statistics
lazy import subprocess
lazy import tempfile
lazy import time
lazy from concurrent.futures import ThreadPoolExecutor

#: Runs one command, then reports its peak RSS (KiB) through the file named in argv[1].
_WRAPPER = (
    "import resource,subprocess,sys;"
    "rc=subprocess.call(sys.argv[2:]);"
    "open(sys.argv[1],'w').write(str(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss));"
    "sys.exit(rc)"
)

#: Output directory named by the command table; each side gets its own instead.
_SHARED_OUTPUT = "/tmp/"  # ruff: ignore[hardcoded-temp-file] -- matched, never written


def read_invocations(path: Path, pattern: str) -> list[str]:
    """Return unique non-help ``rebrew`` invocations from *path* that match *pattern*."""
    with path.open(newline="", encoding="utf-8") as handle:
        rows = [row["invocation"] for row in csv.DictReader(handle, delimiter="\t")]
    return [
        line
        for line in dict.fromkeys(rows)
        if not line.endswith("--help") and re.search(pattern, line)
    ]


def run_once(tree: Path, project: Path, invocation: str, timeout: float) -> dict[str, Any]:
    """Run *invocation* in *project* with the package from *tree* and count its instructions."""
    # Sides must not reuse each other's output files.
    outputs = project / ".rebrew" / "bench-tmp"
    outputs.mkdir(parents=True, exist_ok=True)
    arguments = [
        str(outputs / part.removeprefix(_SHARED_OUTPUT))
        if part.startswith(_SHARED_OUTPUT)
        else part
        for part in shlex.split(invocation)[1:]
    ]
    with tempfile.TemporaryDirectory(prefix="rebrew-instr-") as scratch:
        counts, rss, stdout = (Path(scratch, name) for name in ("perf", "rss", "stdout"))
        env = os.environ | {
            "PYTHONPATH": str(tree / "src"),
            "PYTHONHASHSEED": "0",
            "XDG_CACHE_HOME": str(project / ".rebrew" / "bench-xdg"),
            "NO_COLOR": "1",
        }
        env.pop("PYTHONOPTIMIZE", None)
        command = ["perf", "stat", "-x", ",", "-e", "instructions:u", "-o", str(counts), "--"]
        command += [sys.executable, "-S", "-c", _WRAPPER, str(rss)]
        command += [sys.executable, "-m", "rebrew", *arguments]
        started = time.perf_counter()
        with stdout.open("wb") as sink:
            process = subprocess.Popen(
                command,
                cwd=project,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=sink,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                _, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
                return {"timeout": timeout}
        wall = time.perf_counter() - started
        match = re.search(r"^(\d+),,instructions", counts.read_text(), re.MULTILINE)
        output = stdout.read_bytes().replace(os.fsencode(project), b"<project>")
        return {
            "instructions": int(match[1]) if match else None,
            "exit": process.returncode,
            "peak_rss_kib": int(rss.read_text()) if rss.exists() else None,
            "wall_seconds": round(wall, 4),
            "stdout_bytes": len(output),
            "stdout_sha256": hashlib.sha256(output).hexdigest(),
            "stderr_tail": stderr.decode(errors="replace")[-300:],
        }


def measure(
    tree: Path, project: Path, invocation: str, *, warmups: int, runs: int, timeout: float
) -> dict[str, Any]:
    """Summarize *runs* measured calls after *warmups* unmeasured ones."""
    for _ in range(warmups):
        if "timeout" in (sample := run_once(tree, project, invocation, timeout)):
            return sample
    samples = [run_once(tree, project, invocation, timeout) for _ in range(runs)]
    for sample in samples:
        if sample.get("instructions") is None:
            return sample
    values = [sample["instructions"] for sample in samples]
    return samples[-1] | {
        "instructions": int(statistics.median(values)),
        "instructions_min": min(values),
        "instructions_max": max(values),
        "peak_rss_kib": int(statistics.median(sample["peak_rss_kib"] for sample in samples)),
        "wall_seconds": statistics.median(sample["wall_seconds"] for sample in samples),
        "samples": runs,
    }


def main() -> int:
    """Run the sweep and write JSON to stdout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--side",
        nargs=3,
        action="append",
        required=True,
        metavar=("NAME", "TREE", "PROJECT"),
        help="label, Rebrew source tree and its own project copy (repeat to compare)",
    )
    parser.add_argument(
        "--commands",
        type=Path,
        default=Path(__file__).parents[1] / "docs" / "performance" / "GUILD_COMMANDS.tsv",
    )
    parser.add_argument("--match", default=".", help="regular expression selecting invocations")
    parser.add_argument(
        "--exclude", default=r"(?!)", help="regular expression dropping invocations"
    )
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=4, help="commands in flight per side")
    parser.add_argument("--timeout", type=float, default=60)
    args = parser.parse_args()
    if min(args.runs, args.jobs) < 1 or args.warmups < 0:
        parser.error("--runs and --jobs must be positive and --warmups non-negative")
    invocations = [
        line
        for line in read_invocations(args.commands, args.match)
        if not re.search(args.exclude, line)
    ]
    results: dict[str, dict[str, Any]] = {line: {} for line in invocations}

    def work(item: tuple[str, list[str]]) -> None:
        line, (name, tree, project) = item
        results[line][name] = measure(
            Path(tree).resolve(),
            Path(project).resolve(),
            line,
            warmups=args.warmups,
            runs=args.runs,
            timeout=args.timeout,
        )
        print(f"{name}: {line}", file=sys.stderr)

    with ThreadPoolExecutor(args.jobs * len(args.side)) as pool:
        list(pool.map(work, [(line, side) for line in invocations for side in args.side]))
    json.dump({"metric": "instructions:u", "results": results}, sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
