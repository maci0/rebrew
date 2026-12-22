"""Retired user instructions of ``rebrew`` commands by project size, per source tree.

Generates a synthetic project of 1, 10, 100, ... functions, one C source each, and
counts the second run of every command on a copy of its own. Sizes past ``--max-power``
are left out and commands past ``--timeout`` are recorded as such, never estimated.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
lazy import argparse
lazy import json
lazy import platform
lazy import shutil
lazy import struct
lazy import tempfile
lazy from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
lazy from bin_util import make_pe

lazy from tools.instruction_sweep import measure

_TEXT = 0x401000
_FUNCTION_SIZE = 16
#: Commands that read every source, every metadata row or the whole image.
COMMANDS = (
    "rebrew binary analyze --json",
    "rebrew binary extract list --json",
    f"rebrew binary xrefs {_TEXT:#x} --json",
    "rebrew coverage catalog --json",
    "rebrew data annotate --dry-run --json",
    "rebrew data list --json",
    "rebrew lint --json",
    f"rebrew similarity function {_TEXT:#x} --json",
    "rebrew source graph --json",
    "rebrew source units --json",
    "rebrew status --json",
    "rebrew todo --json",
    "rebrew types contracts --json",
)


def make_project(root: Path, functions: int) -> None:
    """Write a project of *functions* bound sources, each calling its successor."""
    sources = root / "src"
    sources.mkdir(parents=True)
    (root / "original").mkdir()
    (root / "rebrew-project.toml").write_text(
        '[project]\nname = "scaling"\ndefault_target = "GAME"\n'
        '[targets.GAME]\nbinary = "original/game.exe"\nformat = "pe"\narch = "x86_32"\n'
        'reversed_dir = "src"\nmodule = "GAME"\n'
        '[compiler]\nprofile = "msvc-6.0"\n',
        encoding="utf-8",
    )
    code = bytearray()
    for index in range(functions):
        callee = (index + 1) % functions
        # call callee; push 0x401000; ret; nop padding
        code += b"\xe8" + struct.pack("<i", (callee - index) * _FUNCTION_SIZE - 5)
        code += b"\x68" + struct.pack("<I", _TEXT) + b"\xc3" + b"\x90" * 5
    (root / "original" / "game.exe").write_bytes(make_pe(bytes(code)))
    rows = []
    for index in range(functions):
        va = _TEXT + index * _FUNCTION_SIZE
        callee = (index + 1) % functions
        (sources / f"fn_{index}.c").write_text(
            f"typedef int count_{index};\n"
            f"extern int __cdecl fn_{callee}(void);\n"
            f"int g_value_{index} = {index};\n"
            f"/* ADDRESS: GAME {va:#x} */\n"
            f"int __cdecl fn_{index}(void) {{\n"
            f"    count_{index} total = g_value_{index};\n"
            f"    return total + fn_{callee}();\n}}\n",
            encoding="utf-8",
        )
        rows.append((va, f"fn_{index}"))
    (sources / "function_structure.json").write_text(
        json.dumps([{"va": va, "size": _FUNCTION_SIZE, "name": f"_{name}"} for va, name in rows]),
        encoding="utf-8",
    )
    (root / "rebrew-functions.toml").write_text(
        "format = 3\n"
        + "".join(
            f'["GAME.0x{va:08x}"]\nfile = "src/{name}.c"\nkind = "FUNCTION"\n'
            f'name = "{name}"\nsymbol = "_{name}"\nsize = {_FUNCTION_SIZE}\nstatus = "STUB"\n'
            for va, name in rows
        ),
        encoding="utf-8",
    )
    # An unbound global per source, in the padding of its function.
    (root / "rebrew-data.toml").write_text(
        "format = 2\n"
        + "".join(
            f'["GAME.0x{va + 12:08x}"]\nname = "g_value_{index}"\nsize = 4\n'
            for index, (va, _) in enumerate(rows)
        ),
        encoding="utf-8",
    )


def main() -> int:
    """Run the study and write JSON to stdout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--side",
        nargs=2,
        action="append",
        required=True,
        metavar=("NAME", "TREE"),
        help="label and Rebrew source tree (repeat to compare)",
    )
    parser.add_argument("--max-power", type=int, default=4, help="largest project, as 10**N")
    parser.add_argument("--jobs", type=int, default=4, help="commands in flight")
    parser.add_argument("--timeout", type=float, default=60, help="seconds per command run")
    args = parser.parse_args()
    if args.jobs < 1 or args.max_power < 0:
        parser.error("--jobs must be positive and --max-power non-negative")
    results = []
    with tempfile.TemporaryDirectory(prefix="rebrew-scaling-", dir=Path.cwd()) as scratch:
        for power in range(args.max_power + 1):
            template = Path(scratch, "template")
            make_project(template, 10**power)
            cells = [
                (command, name, Path(tree).resolve(), Path(scratch, f"{name}-{number}"))
                for number, command in enumerate(COMMANDS)
                for name, tree in args.side
            ]

            def work(
                cell: tuple[str, str, Path, Path], source: Path = template, n: int = 10**power
            ) -> dict[str, Any]:
                command, name, tree, project = cell
                # A copy per command: parallel commands would race for the caches.
                shutil.copytree(source, project, copy_function=shutil.copyfile)
                sample = measure(tree, project, command, warmups=1, runs=1, timeout=args.timeout)
                shutil.rmtree(project)
                return {"command": command, "side": name, "n": n, **sample}

            with ThreadPoolExecutor(args.jobs) as pool:
                results += pool.map(work, cells)
            shutil.rmtree(template)
            print(f"{10**power} functions", file=sys.stderr)
    json.dump(
        {
            "metric": "instructions:u",
            "unit": "functions, one C source each",
            "host": f"{platform.platform()} {platform.python_version()}",
            "timeout_seconds": args.timeout,
            "results": results,
        },
        sys.stdout,
        indent=1,
    )
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
