"""check_sdist_wheel.py — prove the sdist carries everything the wheel ships.

``pip install rebrew==X`` compiles the sdist when no wheel matches. Its file
list comes from ``MANIFEST.in`` plus setuptools' prune/exclude rules, not the
wheel's package-data list, so a prune rule removing a runtime file ships a
working wheel and a broken sdist. (Subpackage ``src/rebrew/*/AGENTS.md`` is
already ``recursive-exclude``d; the package job asserts ``PRINCIPLES.md``,
``AGENTS.md.template`` and ``agent-skills/`` in the installed wheel.)

``make build`` also rewrites both archives (``tools/normalize_sdist.py``
replaces the sdist's tar and gzip metadata), so the shipped sdist is not
setuptools' byte stream either.

Usage:

    python tools/check_sdist_wheel.py dist/rebrew-1.2.3-py3-none-any.whl \\
        .sdist-check/rebrew-1.2.3-py3-none-any.whl

Build the second wheel *from the sdist* (Makefile ``sdist-check`` target) so
the comparison covers the manifest, prune rules, and post-build rewrite.
Member names and bytes are compared: the wheels should differ only in
timestamps, so payload drift between checkout and sdist fails.
"""

from __future__ import annotations

import sys
lazy import hashlib
lazy import zipfile
lazy from pathlib import Path

# Wheel directory entries: no payload, vary with the build path, not compared.
_IGNORED_DIR_SUFFIX = "/"


def wheel_digests(path: Path) -> dict[str, str]:
    """SHA-256 of each payload file in *path*, keyed by member name."""
    if not path.is_file():
        raise FileNotFoundError(f"no such wheel: {path}")
    with zipfile.ZipFile(path) as zf:
        return {
            info.filename: hashlib.sha256(zf.read(info.filename)).hexdigest()
            for info in zf.infolist()
            if not info.filename.endswith(_IGNORED_DIR_SUFFIX)
        }


def diff_members(shipped: set[str], from_sdist: set[str]) -> list[str]:
    """Report the symmetric difference, worst-first: missing, then extra."""
    missing = sorted(shipped - from_sdist)
    extra = sorted(from_sdist - shipped)
    return [f"missing from the sdist-built wheel: {n}" for n in missing] + [
        f"only in the sdist-built wheel: {n}" for n in extra
    ]


def diff_contents(shipped: dict[str, str], from_sdist: dict[str, str]) -> list[str]:
    """Report members present in both wheels whose bytes differ."""
    return [
        f"content differs: {name} (shipped sha256 {shipped[name][:12]}, "
        f"sdist-built sha256 {from_sdist[name][:12]})"
        for name in sorted(shipped.keys() & from_sdist.keys())
        if shipped[name] != from_sdist[name]
    ]


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(
            "usage: check_sdist_wheel.py <shipped-wheel> <wheel-built-from-sdist>",
            file=sys.stderr,
        )
        return 2
    shipped_path, sdist_path = Path(argv[1]), Path(argv[2])
    shipped = wheel_digests(shipped_path)
    from_sdist = wheel_digests(sdist_path)
    problems = diff_members(set(shipped), set(from_sdist)) + diff_contents(shipped, from_sdist)
    if problems:
        print(
            f"the sdist does not reproduce the wheel ({len(shipped)} files in "
            f"{shipped_path.name}, {len(from_sdist)} in {sdist_path.name}):",
            file=sys.stderr,
        )
        for line in problems:
            print(f"  {line}", file=sys.stderr)
        print(
            "Fix the MANIFEST.in prune/exclude rules (or package-data) so a source "
            "install ships the same runtime files as the wheel.",
            file=sys.stderr,
        )
        return 1
    print(f"sdist reproduces the wheel: {len(shipped)} files, byte-identical")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
