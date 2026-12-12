"""Probe that the dev-group ``ruff`` module resolves in this interpreter.

``make check`` calls this with ``uv run`` (dev group) before the ruff
hooks: a venv synced without the dev group dies inside the hooks with
"Failed to spawn: ruff" after every other hook passed. Exit 0 when
``ruff`` resolves, 1 with the import error named otherwise.

Used instead of an inline ``python -c`` in the Makefile recipe, which
test_ci_pins forbids (a recipe is one shell string with no traceback).
"""

from __future__ import annotations

lazy import sys


def main() -> int:
    """Return 0 when ruff resolves, 1 with the error printed otherwise."""
    try:
        import ruff  # ruff: ignore[unused-import] -- resolution probe; imported for its presence, never used
    except Exception as exc:
        print(f"ruff not runnable: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
