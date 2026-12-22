"""Attribute retired user instructions of one ``rebrew`` command to Python functions.

``perf`` samples the ``instructions:u`` event through CPython's perf trampoline, so the
ranking does not depend on host load. Native frames are charged to the calling Python
function. ``--folded`` writes stacks for flamegraph tools.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path
lazy import argparse
lazy import os
lazy import re
lazy import subprocess
lazy import tempfile

#: Default instructions per sample; folded files hold sample counts.
SAMPLE_PERIOD = 10_000_000
_FRAME = re.compile(r"^\s+[0-9a-f]+ (.*?)(?:\+0x[0-9a-f]+)? \(.*\)$")


def fold(lines: list[str] | subprocess.Popen[str]) -> Counter[tuple[str, ...]]:
    """Fold ``perf script`` text into root-first stacks weighted by sample count."""
    stream = lines if isinstance(lines, list) else lines.stdout
    assert stream is not None
    stacks: Counter[tuple[str, ...]] = Counter()
    frames: list[str] = []
    for line in stream:
        if match := _FRAME.match(line):
            frames.append(match[1])
        elif not line.strip() and frames:
            stacks[tuple(reversed(frames))] += 1
            frames = []
    if frames:
        stacks[tuple(reversed(frames))] += 1
    return stacks


def python_frame(symbol: str) -> str | None:
    """Return ``path:function`` for a trampoline symbol, or None for native code."""
    if not symbol.startswith("py::"):
        return None
    function, _, path = symbol[4:].partition(":")
    return f"{re.sub(r'^.*/(?:src|site-packages|python3[.][0-9]+)/', '', path)}:{function}"


def rank(stacks: Counter[tuple[str, ...]]) -> tuple[int, Counter[str], Counter[str], Counter[str]]:
    """Return total samples and self, inclusive and native-leaf counts."""
    own: Counter[str] = Counter()
    inclusive: Counter[str] = Counter()
    native: Counter[str] = Counter()
    for stack, count in stacks.items():
        names = [name for symbol in stack if (name := python_frame(symbol))]
        own[names[-1] if names else "<native>"] += count
        inclusive.update(dict.fromkeys(names, count))
        native[f"{stack[-1]} < {names[-1] if names else '-'}"] += count
    return stacks.total(), own, inclusive, native


def main() -> int:
    """Record one command and print its rankings."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", type=Path, default=Path(__file__).parents[1])
    parser.add_argument("--project", type=Path, default=Path.cwd())
    parser.add_argument("--period", type=int, default=SAMPLE_PERIOD, help="instructions per sample")
    parser.add_argument("--top", type=int, default=25)
    parser.add_argument("--folded", type=Path, help="write folded stacks here")
    parser.add_argument("arguments", nargs="+", help="rebrew arguments, after --")
    args = parser.parse_args()
    project = args.project.resolve()
    env = os.environ | {
        "PYTHONPATH": str(args.tree.resolve() / "src"),
        "PYTHONHASHSEED": "0",
        "XDG_CACHE_HOME": str(project / ".rebrew" / "bench-xdg"),
        "NO_COLOR": "1",
    }
    env.pop("PYTHONOPTIMIZE", None)
    with tempfile.TemporaryDirectory(prefix="rebrew-prof-") as scratch:
        data = str(Path(scratch, "perf.data"))
        record = ["perf", "record", "-q", "-e", "instructions:u", "-c", str(args.period)]
        # Small ring buffers: concurrent recordings share the per-user mlock allowance.
        record += ["-m", "8", "--call-graph", "fp", "-o", data, "--"]
        record += [sys.executable, "-X", "perf", "-m", "rebrew", *args.arguments]
        subprocess.run(record, cwd=project, env=env, stdout=subprocess.DEVNULL, check=False)
        script = ["perf", "script", "-i", data, "-F", "ip,sym,symoff,dso", "--max-stack", "127"]
        with subprocess.Popen(
            script, stdout=subprocess.PIPE, text=True, errors="replace"
        ) as process:
            stacks = fold(process)
    if not stacks:
        parser.error("perf recorded no samples; see its messages above")
    if args.folded:
        lines = (f"{';'.join(f.replace(';', ':') for f in s)} {n}" for s, n in stacks.items())
        args.folded.write_text("\n".join(lines) + "\n", encoding="utf-8")
    total, own, inclusive, native = rank(stacks)
    print(f"{total * args.period / 1e6:,.0f}M instructions, {total} samples")
    for title, counts in (("self", own), ("inclusive", inclusive), ("native leaf", native)):
        print(f"== {title}")
        for name, count in counts.most_common(args.top * (2 if title == "inclusive" else 1)):
            print(f"{100 * count / total:5.1f}% {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
