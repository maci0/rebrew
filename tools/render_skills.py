"""render_skills.py – render the packaged agent-skills into a target tree.

``src/rebrew/agent-skills/`` is canonical; ``rebrew init`` copies it into a
project with ``<target>`` replaced by the target name. This repo's
``.agents/skills/`` is such a copy, kept in sync by
``tests/test_skills_sync.py``. Unlike ``cp -r`` + ``sed -i`` (GNU-only
``sed``, ``find`` order, partial failure), this render is deterministic
(sorted, UTF-8, LF) and names the failing file. The substitution mirrors
``rebrew.init.agent_skill_files``.

Usage:

    python tools/render_skills.py            # (re)write .agents/skills/
    python tools/render_skills.py --check    # verify it matches, no write
"""

from __future__ import annotations

from pathlib import Path
lazy import argparse
lazy import contextlib
lazy import os
lazy import sys

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "rebrew" / "agent-skills"
DEST = ROOT / ".agents" / "skills"

#: Target name for this repo's .agents/skills/; must match ``tests/test_skills_sync.py``'s RENDER_TARGET.
RENDER_TARGET = "bench"

#: Only these carry ``<target>``; binary assets are copied byte for byte.
_TEXT_SUFFIXES = frozenset({".md"})

PLACEHOLDER = "<target>"


def render(relative: Path, data: bytes) -> bytes:
    """Return *data* with the target placeholder substituted, or unchanged.

    Only prose suffixes are substituted; binary assets are never decoded.
    """
    if relative.suffix not in _TEXT_SUFFIXES:
        return data
    return data.decode("utf-8").replace(PLACEHOLDER, RENDER_TARGET).encode("utf-8")


def _iter_files(root: Path) -> list[Path]:
    """Every regular file under *root*, without descending into ``__pycache__``."""
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in files:
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                found.append(path)
    return sorted(found)


def rendered_tree() -> dict[str, bytes]:
    """Map every file under the packaged tree to its rendered bytes."""
    if not SRC.is_dir():
        raise SystemExit(f"packaged skill tree missing: {SRC}")
    files: dict[str, bytes] = {}
    for path in _iter_files(SRC):
        relative = path.relative_to(SRC)
        files[relative.as_posix()] = render(relative, path.read_bytes())
    if not files:
        raise SystemExit(f"packaged skill tree is empty: {SRC}")
    return files


def _current_tree() -> dict[str, bytes]:
    if not DEST.is_dir():
        return {}
    return {
        path.relative_to(DEST).as_posix(): path.read_bytes() for path in _iter_files(DEST)
    }


def main() -> int:
    """Write (or check) the rendered tree; return 0 when it matches."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify .agents/skills matches the packaged tree (exit 1 on drift) without writing",
    )
    args = parser.parse_args()

    wanted = rendered_tree()
    if args.check:
        current = _current_tree()
        stale = sorted(
            name for name, data in wanted.items() if name not in current or current[name] != data
        )
        extra = sorted(set(current) - set(wanted))
        if stale or extra:
            for name in stale:
                print(f"stale or missing: .agents/skills/{name}", file=sys.stderr)
            for name in extra:
                print(f"not in the packaged tree: .agents/skills/{name}", file=sys.stderr)
            print("run: make gen-skills", file=sys.stderr)
            return 1
        print(f"{len(wanted)} rendered skill files up to date")
        return 0

    # Write new/updated files first (atomic per file), then remove extras.
    # Deleting the tree before rewriting left an empty/partial .agents/skills
    # on crash mid-run; --check then reported mass drift.
    from rebrew.utils import atomic_write_bytes

    DEST.mkdir(parents=True, exist_ok=True)
    for name, data in sorted(wanted.items()):
        out = DEST / name
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(out, data)
    for name in sorted(set(_current_tree()) - set(wanted), reverse=True):
        (DEST / name).unlink(missing_ok=True)
    # Empty dirs only: ``os.walk`` visits *DEST* itself; leave that root.
    for dirpath, _dirs, _files in os.walk(DEST, topdown=False):
        if Path(dirpath) == DEST:
            continue
        with contextlib.suppress(OSError):
            Path(dirpath).rmdir()
    print(f"wrote {len(wanted)} files under {DEST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
