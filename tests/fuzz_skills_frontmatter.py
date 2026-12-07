"""Atheris (libFuzzer) target: SKILL.md frontmatter + skill-name sanitising.

``rebrew.skills.parse_frontmatter`` reads the YAML-ish header of every
``SKILL.md`` a user or a third-party skill pack drops into a skills
directory, and ``safe_skill_name`` folds a directory name into the token
used as a path component downstream.  Arbitrary text must only ever
yield a ``str -> str`` mapping (or ``{}``) and a sanitised name that is
either empty or matches the same charset ``safe_skill_name`` admits,
never another exception, and never a name that disagrees with itself on
a second call (NFD/NFC spellings of one name must fold alike).

Same harness body and invariants as tests/test_property_skills.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the trust
boundary: the same text parsed a second time yields the same mapping --
a first-run success that changes on identical input is a crash the
fuzzer must see, not pass over.

    uv run --frozen --group fuzz --group dev python tests/fuzz_skills_frontmatter.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_skills_frontmatter.py tests/fixtures/skills/workflow.md -runs=1000

Seed corpus: tests/fixtures/skills/*.md (real committed shapes, never
production traffic).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import atheris  # type: ignore[import-untyped]

from rebrew.skills import parse_frontmatter, safe_skill_name

_SAFE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def _assert_safe_name(name: str) -> None:
    assert name == "" or (
        set(name) <= _SAFE_CHARS
        and name.strip(".") != ""
        and not name.startswith("-")
        and not name.endswith("-")
    ), f"unsafe skill name {name!r}"
    assert safe_skill_name(name) == name, f"safe_skill_name not idempotent on {name!r}"


def TestOneInput(data: bytes) -> None:
    """Surrogateescape-decoded bytes only ever yield a ``str -> str`` dict
    and an idempotent safe name; neither call raises, and a second parse
    of the same text agrees with the first."""
    text = data.decode("utf-8", errors="surrogateescape")
    frontmatter = parse_frontmatter(text)
    assert parse_frontmatter(text) == frontmatter
    for key, value in frontmatter.items():
        assert isinstance(key, str) and isinstance(value, str), (key, value)
    _assert_safe_name(safe_skill_name(text))


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
